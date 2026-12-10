/**
 * LSB (Least Significant Bit) Steganography
 * Basic implementation following the traditional approach
 * Used in spatial domain for embedding data in image pixels
 */

/**
 * Embed message into image using LSB technique
 * @param {ImageData|Uint8Array} imageData - Image pixel data (RGBA format)
 * @param {string} message - Message to embed
 * @param {Object} options - Configuration options
 * @returns {Uint8Array} Modified image data
 */
export function lsbEmbed(imageData, message, options = {}) {
  const { channels = [0, 1, 2], bitPlanes = 1 } = options;
  const pixels = imageData.data ? imageData.data : imageData;
  const result = new Uint8Array(pixels);
  const messageBytes = new TextEncoder().encode(message);
  const total = 32 + messageBytes.length * 8;
  const availablePixels = Math.floor(result.length / 4);
  const maxBits = availablePixels * channels.length * bitPlanes;
  if (total > maxBits) throw new Error(`Message too large. Maximum capacity: ${Math.floor((maxBits - 32) / 8)} bytes`);
  // bit i: 32-bit length header (MSB first), then message bytes MSB first (same layout as before, typed arrays)
  const bitAt = (i) => (i < 32 ? (messageBytes.length >>> (31 - i)) & 1 : (messageBytes[(i - 32) >> 3] >> (7 - ((i - 32) & 7))) & 1);
  let bi = 0;
  const nc = channels.length;
  for (let px = 0; px < availablePixels && bi < total; px++) {
    const base = px * 4;
    for (let c = 0; c < nc && bi < total; c++) {
      const bix = base + channels[c];
      let v = result[bix];
      for (let plane = 0; plane < bitPlanes && bi < total; plane++, bi++) v = (v & ~(1 << plane)) | (bitAt(bi) << plane);
      result[bix] = v;
    }
  }
  return result;
}

/**
 * Extract message from image using LSB technique
 * @param {ImageData|Uint8Array} imageData - Image pixel data
 * @param {Object} options - Configuration options
 * @returns {string} Extracted message
 */
export function lsbExtract(imageData, options = {}) {
  const { channels = [0, 1, 2], bitPlanes = 1 } = options;
  const pixels = imageData.data ? imageData.data : imageData;
  const availablePixels = Math.floor(pixels.length / 4);
  const nc = channels.length;
  // bit reader over pixels in the embedding order
  let px = 0, c = 0, plane = 0;
  const next = () => { const v = (pixels[px * 4 + channels[c]] >> plane) & 1; if (++plane >= bitPlanes) { plane = 0; if (++c >= nc) { c = 0; px++; } } return v; };
  if (availablePixels * nc * bitPlanes < 32) throw new Error('Invalid message length detected. The image may not contain embedded data or may be corrupted.');
  let messageLength = 0; for (let i = 0; i < 32; i++) messageLength = ((messageLength << 1) | next()) >>> 0;
  if (messageLength <= 0 || messageLength * 8 + 32 > availablePixels * nc) { // must fit the carrier
    throw new Error('Invalid message length detected. The image may not contain embedded data or may be corrupted.');
  }
  const totalBitsNeeded = 32 + messageLength * 8, maxAvailableBits = availablePixels * nc * bitPlanes;
  if (totalBitsNeeded > maxAvailableBits) throw new Error(`Message length exceeds image capacity. Required: ${totalBitsNeeded} bits, Available: ${maxAvailableBits} bits`);
  const out = new Uint8Array(messageLength);
  for (let i = 0; i < messageLength; i++) { let b = 0; for (let k = 0; k < 8; k++) b = (b << 1) | next(); out[i] = b; }
  try {
    return new TextDecoder().decode(out);
  } catch (error) {
    throw new Error('Failed to decode extracted message. The image may not contain valid embedded data.');
  }
}

/**
 * Analyze LSB embedding capacity and quality impact
 * @param {number} width - Image width
 * @param {number} height - Image height
 * @param {Object} options - Analysis options
 * @returns {Object} Analysis results
 */
export function analyzeLSBCapacity(width, height, options = {}) {
  const {
    channels = 3, // RGB
    bitPlanes = 1
  } = options;
  
  const totalPixels = width * height;
  const maxBits = totalPixels * channels * bitPlanes;
  const maxBytes = Math.floor((maxBits - 32) / 8); // Account for length header
  
  return {
    totalPixels,
    maxBits,
    maxBytes,
    maxChars: maxBytes, // Assuming UTF-8
    qualityImpact: bitPlanes === 1 ? 'Minimal' : bitPlanes <= 2 ? 'Low' : 'Noticeable',
    detectionResistance: bitPlanes === 1 ? 'Good' : 'Moderate',
    recommendedUse: bitPlanes === 1 ? 'General purpose' : 'High capacity needs'
  };
}