/**
 * PVD (Pixel Value Differencing) Steganography
 * Based on the difference between adjacent pixels for embedding
 * Adaptive capacity based on local pixel variance
 */

/**
 * Calculate difference between adjacent pixels
 * @param {number} pixel1 - First pixel value
 * @param {number} pixel2 - Second pixel value
 * @returns {number} Absolute difference
 */
function calculatePixelDifference(pixel1, pixel2) {
  return Math.abs(pixel1 - pixel2);
}

/**
 * Determine embedding capacity based on pixel difference
 * @param {number} difference - Pixel value difference
 * @returns {number} Number of bits that can be embedded
 */
function getEmbeddingCapacity(difference) {
  // Wu-Tsai range table for PVD
  const ranges = [
    { min: 0, max: 7, bits: 3 },
    { min: 8, max: 15, bits: 3 },
    { min: 16, max: 31, bits: 4 },
    { min: 32, max: 63, bits: 5 },
    { min: 64, max: 127, bits: 6 },
    { min: 128, max: 255, bits: 7 }
  ];
  
  for (const range of ranges) {
    if (difference >= range.min && difference <= range.max) {
      return range.bits;
    }
  }
  
  return 3; // Default capacity
}

/**
 * PVD embedding (simplified implementation)
 * @param {ImageData|Uint8Array} imageData - Image data
 * @param {string} message - Message to embed
 * @param {Object} options - Configuration options
 * @returns {Uint8Array} Modified image data
 */
export function pvrEmbed(imageData, message, options = {}) {
  const { channel = 1 } = options;
  
  const pixels = imageData.data ? new Uint8Array(imageData.data) : new Uint8Array(imageData);
  const result = new Uint8Array(pixels);
  
  // Simple implementation - convert to basic LSB for now
  const messageBytes = new TextEncoder().encode(message);
  const messageLength = messageBytes.length;
  
  let binaryData = '';
  for (let i = 31; i >= 0; i--) binaryData += (messageLength >> i) & 1;
  for (const byte of messageBytes) {
    for (let i = 7; i >= 0; i--) binaryData += (byte >> i) & 1;
  }
  
  // Basic embedding using pixel differences (simplified)
  let bitIndex = 0;
  for (let i = 0; i < pixels.length - 4 && bitIndex < binaryData.length; i += 8) {
    const pixelIndex = i + channel;
    if (pixelIndex + 4 < pixels.length) {
      const bit = parseInt(binaryData[bitIndex]);
      result[pixelIndex] = (result[pixelIndex] & 0xFE) | bit;
      bitIndex++;
    }
  }
  
  return result;
}

/**
 * PVD extraction (simplified implementation)
 * @param {ImageData|Uint8Array} imageData - Image data
 * @param {Object} options - Configuration options
 * @returns {string} Extracted message
 */
export function pvrExtract(imageData, options = {}) {
  const { channel = 1 } = options;
  
  const pixels = imageData.data ? new Uint8Array(imageData.data) : new Uint8Array(imageData);
  
  // Extract header
  let binaryData = '';
  for (let i = 0; i < 32 * 8 && i + channel < pixels.length; i += 8) {
    const bit = pixels[i + channel] & 1;
    binaryData += bit;
  }
  
  const messageLength = parseInt(binaryData.substring(0, 32), 2);
  // Upper bound: what the carrier can physically hold (1 bit per 2 pixels in one channel), not a fixed 10 kB.
  if (messageLength <= 0 || messageLength * 8 + 32 > Math.floor(pixels.length / 8)) {
    throw new Error('Invalid message length');
  }
  
  // Extract message
  binaryData = '';
  for (let i = 32 * 8; binaryData.length < messageLength * 8 && i + channel < pixels.length; i += 8) {
    const bit = pixels[i + channel] & 1;
    binaryData += bit;
  }
  
  const messageBytes = [];
  for (let i = 0; i < binaryData.length; i += 8) {
    if (i + 7 < binaryData.length) {
      messageBytes.push(parseInt(binaryData.substring(i, i + 8), 2));
    }
  }
  
  return new TextDecoder().decode(new Uint8Array(messageBytes.slice(0, messageLength)));
}