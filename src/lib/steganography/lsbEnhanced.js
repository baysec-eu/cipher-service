/**
 * Enhanced LSB Steganography
 * Implements advanced techniques from 2024-2025 research:
 * - Magic Matrix-based embedding
 * - Multi-Level Encryption Algorithm (MLEA)
 * - Adaptive pixel selection
 * - Reduced statistical detectability
 */

/**
 * Generate Magic Matrix for enhanced security
 * @param {number} size - Matrix size
 * @param {number} seed - Random seed
 * @returns {Array} Magic matrix
 */
function generateMagicMatrix(size, seed = 0) {
  // Simple PRNG for reproducible results
  let rng = seed;
  const next = () => {
    rng = (rng * 9301 + 49297) % 233280;
    return rng / 233280;
  };
  
  const matrix = [];
  for (let i = 0; i < size; i++) {
    matrix[i] = [];
    for (let j = 0; j < size; j++) {
      matrix[i][j] = Math.floor(next() * 256);
    }
  }
  return matrix;
}

/**
 * Multi-Level Encryption Algorithm (MLEA)
 * @param {Uint8Array} data - Data to encrypt
 * @param {string} key - Encryption key
 * @returns {Uint8Array} Encrypted data
 */
function mleaEncrypt(data, key) {
  const keyBytes = new TextEncoder().encode(key);
  const encrypted = new Uint8Array(data.length);
  
  for (let i = 0; i < data.length; i++) {
    // Multi-level XOR with key rotation and bit manipulation
    let byte = data[i];
    const keyByte = keyBytes[i % keyBytes.length];
    
    // Level 1: XOR with key
    byte ^= keyByte;
    
    // Level 2: Bit rotation based on position
    const rotation = (i % 8);
    byte = ((byte << rotation) | (byte >> (8 - rotation))) & 0xFF;
    
    // Level 3: XOR with position-based value
    byte ^= (i & 0xFF);
    
    encrypted[i] = byte;
  }
  
  return encrypted;
}

/**
 * MLEA Decryption
 * @param {Uint8Array} data - Encrypted data
 * @param {string} key - Decryption key
 * @returns {Uint8Array} Decrypted data
 */
function mleaDecrypt(data, key) {
  const keyBytes = new TextEncoder().encode(key);
  const decrypted = new Uint8Array(data.length);
  
  for (let i = 0; i < data.length; i++) {
    let byte = data[i];
    const keyByte = keyBytes[i % keyBytes.length];
    
    // Reverse Level 3: XOR with position-based value
    byte ^= (i & 0xFF);
    
    // Reverse Level 2: Bit rotation
    const rotation = (i % 8);
    byte = ((byte >> rotation) | (byte << (8 - rotation))) & 0xFF;
    
    // Reverse Level 1: XOR with key
    byte ^= keyByte;
    
    decrypted[i] = byte;
  }
  
  return decrypted;
}

/**
 * Calculate edge detection score for adaptive embedding
 * @param {Uint8Array} pixels - Image pixels
 * @param {number} width - Image width
 * @param {number} pixelIndex - Current pixel index
 * @returns {number} Edge score (higher = more suitable for embedding)
 */
function calculateEdgeScore(pixels, width, pixelIndex) {
  const x = (pixelIndex / 4) % width;
  const y = Math.floor((pixelIndex / 4) / width);
  
  if (x === 0 || y === 0 || x === width - 1) return 0; // Skip border pixels
  
  // Get neighboring pixel values for edge detection.
  // Mask off the LSB so the score is invariant to pure-LSB embedding; this is
  // what makes adaptive location selection reproducible at extraction time.
  const left = pixels[pixelIndex - 4] & 0xFE;
  const right = pixels[pixelIndex + 4] & 0xFE;
  const up = pixels[pixelIndex - width * 4] & 0xFE;
  const down = pixels[pixelIndex + width * 4] & 0xFE;
  
  // Calculate gradient magnitude (simplified Sobel)
  const gx = Math.abs(right - left) / 2;
  const gy = Math.abs(down - up) / 2;
  const gradient = Math.sqrt(gx * gx + gy * gy);
  
  return gradient;
}

/**
 * Enhanced LSB embedding with advanced security features
 * @param {ImageData|Uint8Array} imageData - Image pixel data
 * @param {string} message - Message to embed
 * @param {Object} options - Configuration options
 * @returns {Uint8Array} Modified image data
 */
/**
 * Build the deterministic scan order of channel byte indices.
 * @param {number} availablePixels - Number of RGBA pixels
 * @param {Array} channels - Channels to use
 * @returns {Array} Ordered byte indices (pixel*4 + channel)
 */
function buildScanOrder(availablePixels, channels) {
  const scan = [];
  for (let pixelIndex = 0; pixelIndex < availablePixels; pixelIndex++) {
    for (const channel of channels) {
      scan.push(pixelIndex * 4 + channel);
    }
  }
  return scan;
}

/**
 * Determine the ordered list of byte indices used for the MESSAGE payload.
 * The 64-bit header always lives in the first 64 scan positions (plain LSB),
 * so message locations must exclude those. Selection uses LSB-masked edge
 * scores so it is identical before and after pure-LSB embedding.
 * @returns {Array} Ordered byte indices for the message bits
 */
function computeMessageLocations(pixels, width, channels, scan, useAdaptiveEmbedding, edgeThreshold) {
  const headerSet = new Set(scan.slice(0, 64));

  if (!useAdaptiveEmbedding) {
    return scan.slice(64);
  }

  const candidates = [];
  for (const index of scan) {
    if (headerSet.has(index)) continue;
    const score = calculateEdgeScore(pixels, width, index);
    if (score >= edgeThreshold) {
      candidates.push({ index, score, order: index });
    }
  }
  // Stable sort by score desc, tie-break on scan order for reproducibility
  candidates.sort((a, b) => (b.score - a.score) || (a.order - b.order));
  return candidates.map((c) => c.index);
}

export function lsbEnhancedEmbed(imageData, message, options = {}) {
  const {
    channels = [0, 1, 2], // RGB channels
    password = 'steganography2025',
    useAdaptiveEmbedding = false,
    useMagicMatrix = true,
    encryptMessage = true,
    edgeThreshold = 8
  } = options;

  const pixels = imageData.data ? new Uint8Array(imageData.data) : new Uint8Array(imageData);
  const result = new Uint8Array(pixels);
  const width = imageData.width || Math.round(Math.sqrt(pixels.length / 4));
  const availablePixels = Math.floor(pixels.length / 4);

  // Prepare message data
  let messageBytes = new TextEncoder().encode(message);
  if (encryptMessage) {
    messageBytes = mleaEncrypt(messageBytes, password);
  }
  const messageLength = messageBytes.length;
  const messageBits = messageLength * 8;

  // 64-bit header: length (32) + checksum (16) + flags (16), embedded plainly
  const checksum = messageBytes.reduce((sum, byte) => (sum + byte) & 0xFFFF, 0);
  const flags = (encryptMessage ? 1 : 0) | (useMagicMatrix ? 2 : 0) | (useAdaptiveEmbedding ? 4 : 0);

  let headerBits = '';
  for (let i = 31; i >= 0; i--) headerBits += (messageLength >> i) & 1;
  for (let i = 15; i >= 0; i--) headerBits += (checksum >> i) & 1;
  for (let i = 15; i >= 0; i--) headerBits += (flags >> i) & 1;

  let messageBinary = '';
  for (const byte of messageBytes) {
    for (let i = 7; i >= 0; i--) messageBinary += (byte >> i) & 1;
  }

  const scan = buildScanOrder(availablePixels, channels);
  if (scan.length < 64) {
    throw new Error('Carrier too small for enhanced LSB header');
  }

  // Header -> first 64 scan positions, plain LSB replacement
  for (let i = 0; i < 64; i++) {
    const byteIndex = scan[i];
    result[byteIndex] = (result[byteIndex] & 0xFE) | parseInt(headerBits[i], 10);
  }

  // Message locations (exclude header positions)
  const messageLocations = computeMessageLocations(
    pixels, width, channels, scan, useAdaptiveEmbedding, edgeThreshold
  );

  if (messageBits > messageLocations.length) {
    throw new Error(`Message too large. Required: ${messageBits} bits, Available: ${messageLocations.length} bits`);
  }

  // Magic matrix sized from the (both-sides-known) message bit count
  let magicMatrix = null;
  let matrixSize = 0;
  if (useMagicMatrix) {
    matrixSize = Math.max(1, Math.ceil(Math.sqrt(messageBits || 1)));
    magicMatrix = generateMagicMatrix(matrixSize, password.length);
  }

  // Embed message bits (plain LSB replacement, optional magic-matrix whitening)
  for (let k = 0; k < messageBits; k++) {
    const byteIndex = messageLocations[k];
    let bit = parseInt(messageBinary[k], 10);
    if (magicMatrix) {
      const row = Math.floor(k / matrixSize) % matrixSize;
      const col = k % matrixSize;
      bit ^= (magicMatrix[row][col] & 1);
    }
    result[byteIndex] = (result[byteIndex] & 0xFE) | bit;
  }

  return result;
}

/**
 * Enhanced LSB extraction with security verification
 * @param {ImageData|Uint8Array} imageData - Image pixel data
 * @param {Object} options - Configuration options
 * @returns {string} Extracted message
 */
export function lsbEnhancedExtract(imageData, options = {}) {
  const {
    channels = [0, 1, 2],
    password = 'steganography2025',
    edgeThreshold = 8
  } = options;

  const pixels = imageData.data ? new Uint8Array(imageData.data) : new Uint8Array(imageData);
  const width = imageData.width || Math.round(Math.sqrt(pixels.length / 4));
  const availablePixels = Math.floor(pixels.length / 4);

  const scan = buildScanOrder(availablePixels, channels);
  if (scan.length < 64) {
    throw new Error('Carrier too small for enhanced LSB header');
  }

  // Step 1: Read the 64-bit header from the first 64 scan positions (plain LSB)
  let binaryHeader = '';
  for (let i = 0; i < 64; i++) {
    binaryHeader += pixels[scan[i]] & 1;
  }

  const messageLength = parseInt(binaryHeader.substring(0, 32), 2);
  const expectedChecksum = parseInt(binaryHeader.substring(32, 48), 2);
  const flags = parseInt(binaryHeader.substring(48, 64), 2);

  const encryptMessage = (flags & 1) !== 0;
  const useMagicMatrix = (flags & 2) !== 0;
  const useAdaptiveEmbedding = (flags & 4) !== 0;

  // Bound by what the carrier can hold (3 bits per pixel), not a fixed 1 MB.
  const pixelsLen = (imageData.data ? imageData.data.length : imageData.length) || 0;
  if (messageLength <= 0 || messageLength * 8 + 64 > (pixelsLen / 4) * 3) {
    throw new Error('Invalid message length. Image may not contain embedded data.');
  }
  const messageBits = messageLength * 8;

  // Step 2: Rebuild the SAME message locations as embedding
  const messageLocations = computeMessageLocations(
    pixels, width, channels, scan, useAdaptiveEmbedding, edgeThreshold
  );

  if (messageBits > messageLocations.length) {
    throw new Error('Invalid message length. Image may not contain embedded data.');
  }

  // Step 3: Magic matrix sized identically from the message bit count
  let magicMatrix = null;
  let matrixSize = 0;
  if (useMagicMatrix) {
    matrixSize = Math.max(1, Math.ceil(Math.sqrt(messageBits || 1)));
    magicMatrix = generateMagicMatrix(matrixSize, password.length);
  }

  // Step 4: Read message bits, reversing the magic-matrix whitening
  let binaryData = '';
  for (let k = 0; k < messageBits; k++) {
    let bit = pixels[messageLocations[k]] & 1;
    if (magicMatrix) {
      const row = Math.floor(k / matrixSize) % matrixSize;
      const col = k % matrixSize;
      bit ^= (magicMatrix[row][col] & 1);
    }
    binaryData += bit;
  }

  // Step 5: Convert binary to bytes
  const messageBytes = [];
  for (let i = 0; i < binaryData.length; i += 8) {
    if (i + 7 < binaryData.length) {
      const byte = parseInt(binaryData.substring(i, i + 8), 2);
      messageBytes.push(byte);
    }
  }

  const extractedBytes = new Uint8Array(messageBytes.slice(0, messageLength));
  
  // Step 6: Verify checksum
  const actualChecksum = extractedBytes.reduce((sum, byte) => (sum + byte) & 0xFFFF, 0);
  if (actualChecksum !== expectedChecksum) {
    throw new Error('Checksum mismatch. Data may be corrupted or invalid.');
  }
  
  // Step 7: Decrypt if necessary
  let finalBytes = extractedBytes;
  if (encryptMessage) {
    finalBytes = mleaDecrypt(extractedBytes, password);
  }
  
  // Step 8: Decode message
  try {
    return new TextDecoder().decode(finalBytes);
  } catch (error) {
    throw new Error('Failed to decode extracted message. Data may be corrupted.');
  }
}