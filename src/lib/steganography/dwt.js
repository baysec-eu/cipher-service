import { makeTileCodec, makeLumaCodec } from './clipAware.js';
/**
 * DWT-based Steganography
 * Implements Discrete Wavelet Transform domain embedding
 * Provides good balance between imperceptibility and robustness
 * Based on 2024-2025 research in wavelet domain techniques
 */

/**
 * Haar Wavelet Transform (1D)
 * @param {Array} data - Input signal
 * @returns {Object} {approximation, detail} coefficients
 */
function haarTransform1D(data) {
  const length = data.length;
  if (length % 2 !== 0) {
    throw new Error('Data length must be even for Haar transform');
  }
  
  const approximation = new Array(length / 2);
  const detail = new Array(length / 2);
  
  for (let i = 0; i < length / 2; i++) {
    approximation[i] = (data[2 * i] + data[2 * i + 1]) / Math.sqrt(2);
    detail[i] = (data[2 * i] - data[2 * i + 1]) / Math.sqrt(2);
  }
  
  return { approximation, detail };
}

/**
 * Inverse Haar Wavelet Transform (1D)
 * @param {Array} approximation - Low frequency coefficients
 * @param {Array} detail - High frequency coefficients
 * @returns {Array} Reconstructed signal
 */
function haarInverseTransform1D(approximation, detail) {
  if (approximation.length !== detail.length) {
    throw new Error('Approximation and detail arrays must have same length');
  }
  
  const length = approximation.length * 2;
  const result = new Array(length);
  
  for (let i = 0; i < approximation.length; i++) {
    result[2 * i] = (approximation[i] + detail[i]) / Math.sqrt(2);
    result[2 * i + 1] = (approximation[i] - detail[i]) / Math.sqrt(2);
  }
  
  return result;
}

/**
 * 2D Haar Wavelet Transform
 * @param {Array} matrix - 2D input matrix
 * @returns {Object} Wavelet coefficients {LL, LH, HL, HH}
 */
function haarTransform2D(matrix) {
  const rows = matrix.length;
  const cols = matrix[0].length;
  
  if (rows % 2 !== 0 || cols % 2 !== 0) {
    throw new Error('Matrix dimensions must be even');
  }
  
  // Transform rows first
  const rowTransformed = Array(rows).fill().map(() => Array(cols));
  for (let i = 0; i < rows; i++) {
    const { approximation, detail } = haarTransform1D(matrix[i]);
    rowTransformed[i] = [...approximation, ...detail];
  }
  
  // Transform columns
  const result = {
    LL: Array(rows / 2).fill().map(() => Array(cols / 2)),
    LH: Array(rows / 2).fill().map(() => Array(cols / 2)),
    HL: Array(rows / 2).fill().map(() => Array(cols / 2)),
    HH: Array(rows / 2).fill().map(() => Array(cols / 2))
  };
  
  // Apply column-wise transform
  for (let j = 0; j < cols; j++) {
    const column = Array(rows);
    for (let i = 0; i < rows; i++) {
      column[i] = rowTransformed[i][j];
    }
    
    const { approximation, detail } = haarTransform1D(column);
    
    for (let i = 0; i < rows / 2; i++) {
      if (j < cols / 2) {
        result.LL[i][j] = approximation[i];
        result.HL[i][j] = detail[i];
      } else {
        result.LH[i][j - cols / 2] = approximation[i];
        result.HH[i][j - cols / 2] = detail[i];
      }
    }
  }
  
  return result;
}

/**
 * Inverse 2D Haar Wavelet Transform
 * @param {Object} coeffs - Wavelet coefficients {LL, LH, HL, HH}
 * @returns {Array} Reconstructed 2D matrix
 */
function haarInverseTransform2D(coeffs) {
  const { LL, LH, HL, HH } = coeffs;
  const rows = LL.length * 2;
  const cols = LL[0].length * 2;
  
  // Reconstruct column-wise first
  const colReconstructed = Array(rows).fill().map(() => Array(cols));
  
  for (let j = 0; j < cols; j++) {
    let approximation = Array(rows / 2);
    let detail = Array(rows / 2);
    
    for (let i = 0; i < rows / 2; i++) {
      if (j < cols / 2) {
        approximation[i] = LL[i][j];
        detail[i] = HL[i][j];
      } else {
        approximation[i] = LH[i][j - cols / 2];
        detail[i] = HH[i][j - cols / 2];
      }
    }
    
    const column = haarInverseTransform1D(approximation, detail);
    for (let i = 0; i < rows; i++) {
      colReconstructed[i][j] = column[i];
    }
  }
  
  // Reconstruct row-wise
  const result = Array(rows).fill().map(() => Array(cols));
  
  for (let i = 0; i < rows; i++) {
    const approximation = colReconstructed[i].slice(0, cols / 2);
    const detail = colReconstructed[i].slice(cols / 2);
    result[i] = haarInverseTransform1D(approximation, detail);
  }
  
  return result;
}

/**
 * Multi-level Wavelet Decomposition
 * @param {Array} matrix - Input 2D matrix
 * @param {number} levels - Number of decomposition levels
 * @returns {Object} Multi-level coefficients
 */
function multiLevelWaveletTransform(matrix, levels = 2) {
  let current = matrix;
  const coefficients = [];
  
  for (let level = 0; level < levels; level++) {
    const transform = haarTransform2D(current);
    coefficients.push({
      level: level + 1,
      LH: transform.LH,
      HL: transform.HL,
      HH: transform.HH
    });
    
    // Use LL coefficients for next level
    current = transform.LL;
  }
  
  // Add final LL coefficients
  coefficients[levels - 1].LL = current;
  
  return coefficients;
}

/**
 * Multi-level Wavelet Reconstruction
 * @param {Array} coefficients - Multi-level coefficients
 * @returns {Array} Reconstructed matrix
 */
function multiLevelWaveletInverse(coefficients) {
  let current = coefficients[coefficients.length - 1].LL;
  
  for (let i = coefficients.length - 1; i >= 0; i--) {
    const coeff = coefficients[i];
    current = haarInverseTransform2D({
      LL: current,
      LH: coeff.LH,
      HL: coeff.HL,
      HH: coeff.HH
    });
  }
  
  return current;
}


/**
 * Get coefficient value from position
 * @param {Array} coefficients - Wavelet coefficients
 * @param {Object} position - Position object
 * @returns {number} Coefficient value
 */
function getCoefficient(coefficients, position) {
  const { level, band, row, col } = position;
  return coefficients[level][band][row][col];
}

/**
 * Set coefficient value at position
 * @param {Array} coefficients - Wavelet coefficients
 * @param {Object} position - Position object
 * @param {number} value - New value
 */
function setCoefficient(coefficients, position, value) {
  const { level, band, row, col } = position;
  coefficients[level][band][row][col] = value;
}

/**
 * Embed one bit into a coefficient with Quantization Index Modulation (QIM).
 * Uses a FIXED step (not magnitude-adaptive) so extraction is exactly invertible:
 * the coefficient is snapped to q * (an integer index whose parity equals the bit).
 * @param {number} coefficient - Original coefficient
 * @param {number} bit - Bit to embed (0 or 1)
 * @param {number} quantStep - Fixed quantization step
 * @returns {number} Modified coefficient
 */
function embedBitInWaveletCoeff(coefficient, bit, quantStep = 16) {
  const q = quantStep;
  let n = Math.round(coefficient / q);
  const parity = ((n % 2) + 2) % 2;
  if (parity !== bit) {
    // Move to the nearest index of the opposite parity to limit distortion
    const frac = coefficient / q - n;
    n += frac >= 0 ? 1 : -1;
  }
  return n * q;
}

/**
 * Extract a bit from a QIM-modulated coefficient (parity of the quantized index).
 * @param {number} coefficient - Wavelet coefficient
 * @param {number} quantStep - Fixed quantization step
 * @returns {number} Extracted bit (0 or 1)
 */
function extractBitFromWaveletCoeff(coefficient, quantStep = 16) {
  const n = Math.round(coefficient / quantStep);
  return ((n % 2) + 2) % 2;
}

/**
 * Deterministically collect every detail-coefficient position across all levels,
 * in a fixed order that does NOT depend on coefficient values (so embed and
 * extract pick the exact same positions in the exact same order).
 * @param {Array} coefficients - Multi-level coefficients
 * @returns {Array} Ordered position objects {level, band, row, col}
 */
function collectDetailPositions(coefficients) {
  const positions = [];
  for (let level = 0; level < coefficients.length; level++) {
    for (const band of ['LH', 'HL', 'HH']) {
      const grid = coefficients[level][band];
      for (let i = 0; i < grid.length; i++) {
        for (let j = 0; j < grid[i].length; j++) {
          positions.push({ level, band, row: i, col: j });
        }
      }
    }
  }
  return positions;
}

/**
 * Convert image channel to matrix
 * @param {Uint8Array} pixels - Image pixels
 * @param {number} width - Image width
 * @param {number} height - Image height
 * @param {number} channel - Channel index
 * @returns {Array} 2D matrix
 */
function channelToMatrix(pixels, width, height, channel) {
  const matrix = Array(height).fill().map(() => Array(width));
  
  for (let y = 0; y < height; y++) {
    for (let x = 0; x < width; x++) {
      const pixelIndex = (y * width + x) * 4 + channel;
      matrix[y][x] = pixels[pixelIndex];
    }
  }
  
  return matrix;
}

/**
 * Convert matrix back to image channel
 * @param {Array} matrix - 2D matrix
 * @param {Uint8Array} originalPixels - Original pixels
 * @param {number} width - Image width
 * @param {number} height - Image height
 * @param {number} channel - Channel index
 * @returns {Uint8Array} Modified pixels
 */
function matrixToChannel(matrix, originalPixels, width, height, channel) {
  const result = new Uint8Array(originalPixels);
  
  for (let y = 0; y < height; y++) {
    for (let x = 0; x < width; x++) {
      const pixelIndex = (y * width + x) * 4 + channel;
      const value = Math.round(matrix[y][x]);
      result[pixelIndex] = Math.max(0, Math.min(255, value));
    }
  }
  
  return result;
}

/**
 * Embed message using DWT-based steganography
 * @param {ImageData|Uint8Array} imageData - Image data
 * @param {string} message - Message to embed
 * @param {Object} options - Configuration options
 * @returns {Uint8Array} Modified image data
 */
function dwtEmbedV1(imageData, message, options = {}) {
  const {
    channel = 1, // Green channel
    levels = 2, // Decomposition levels
    quantStep = 16
  } = options;

  const pixels = imageData.data ? new Uint8Array(imageData.data) : new Uint8Array(imageData);
  const width = imageData.width || Math.round(Math.sqrt(pixels.length / 4));
  const height = imageData.height || Math.round(Math.sqrt(pixels.length / 4));
  
  // Ensure dimensions are powers of 2
  const adjustedWidth = Math.pow(2, Math.floor(Math.log2(width)));
  const adjustedHeight = Math.pow(2, Math.floor(Math.log2(height)));
  
  // Prepare message
  const messageBytes = new TextEncoder().encode(message);
  const messageLength = messageBytes.length;
  
  // Create binary data with header
  let binaryData = '';
  
  // Add 32-bit length header
  for (let i = 31; i >= 0; i--) {
    binaryData += (messageLength >> i) & 1;
  }
  
  // Add message data
  for (const byte of messageBytes) {
    for (let i = 7; i >= 0; i--) {
      binaryData += (byte >> i) & 1;
    }
  }
  
  // Convert channel to matrix
  const matrix = channelToMatrix(pixels, adjustedWidth, adjustedHeight, channel);
  
  // Apply multi-level wavelet transform
  const coefficients = multiLevelWaveletTransform(matrix, levels);
  
  // Use a fixed, value-independent set of detail coefficients so the exact same
  // positions are recoverable at extraction time.
  const embeddingPositions = collectDetailPositions(coefficients);

  // Check capacity
  if (binaryData.length > embeddingPositions.length) {
    throw new Error(`Message too large. Maximum capacity: ${Math.floor((embeddingPositions.length - 32) / 8)} bytes`);
  }
  
  // Embed data
  for (let i = 0; i < binaryData.length; i++) {
    const position = embeddingPositions[i];
    const bit = parseInt(binaryData[i]);
    const originalValue = getCoefficient(coefficients, position);
    const modifiedValue = embedBitInWaveletCoeff(originalValue, bit, quantStep);
    setCoefficient(coefficients, position, modifiedValue);
  }
  
  // Reconstruct matrix
  const reconstructedMatrix = multiLevelWaveletInverse(coefficients);
  
  // Convert back to image
  return matrixToChannel(reconstructedMatrix, pixels, adjustedWidth, adjustedHeight, channel);
}

/**
 * Extract message using DWT-based steganography
 * @param {ImageData|Uint8Array} imageData - Image data
 * @param {Object} options - Configuration options
 * @returns {string} Extracted message
 */
function dwtExtractV1(imageData, options = {}) {
  const {
    channel = 1,
    levels = 2,
    quantStep = 16
  } = options;

  const pixels = imageData.data ? new Uint8Array(imageData.data) : new Uint8Array(imageData);
  const width = imageData.width || Math.round(Math.sqrt(pixels.length / 4));
  const height = imageData.height || Math.round(Math.sqrt(pixels.length / 4));

  const adjustedWidth = Math.pow(2, Math.floor(Math.log2(width)));
  const adjustedHeight = Math.pow(2, Math.floor(Math.log2(height)));

  // Convert channel to matrix
  const matrix = channelToMatrix(pixels, adjustedWidth, adjustedHeight, channel);

  // Apply multi-level wavelet transform
  const coefficients = multiLevelWaveletTransform(matrix, levels);

  // Select same coefficients as embedding (fixed, value-independent order)
  const embeddingPositions = collectDetailPositions(coefficients);
  
  // Extract header (32 bits)
  let binaryData = '';
  for (let i = 0; i < Math.min(32, embeddingPositions.length); i++) {
    const position = embeddingPositions[i];
    const coefficient = getCoefficient(coefficients, position);
    const bit = extractBitFromWaveletCoeff(coefficient, quantStep);
    binaryData += bit;
  }
  
  // Parse message length
  const messageLength = parseInt(binaryData.substring(0, 32), 2);
  
  if (messageLength <= 0 || messageLength > 1000000) {
    throw new Error('Invalid message length detected. Image may not contain embedded data.');
  }
  
  // Extract message data
  binaryData = '';
  const totalBitsNeeded = messageLength * 8;
  
  for (let i = 32; i < Math.min(32 + totalBitsNeeded, embeddingPositions.length); i++) {
    const position = embeddingPositions[i];
    const coefficient = getCoefficient(coefficients, position);
    const bit = extractBitFromWaveletCoeff(coefficient, quantStep);
    binaryData += bit;
  }
  
  // Convert binary to bytes
  const messageBytes = [];
  for (let i = 0; i < binaryData.length; i += 8) {
    if (i + 7 < binaryData.length) {
      const byte = parseInt(binaryData.substring(i, i + 8), 2);
      messageBytes.push(byte);
    }
  }
  
  // Decode message
  try {
    const extractedBytes = new Uint8Array(messageBytes.slice(0, messageLength));
    return new TextDecoder().decode(extractedBytes);
  } catch (error) {
    throw new Error('Failed to decode extracted message. Data may be corrupted.');
  }
}

// ---------------------------------------------------------------------------
// Version 2 (clip-aware, see clipAware.js). A 2-level orthonormal Haar transform
// is local to 4x4 tiles, so each tile is embedded and checked on its own: its 15
// detail coefficients carry bits, the LL term absorbs a small nudge away from the
// bounds, tiles that would clip are skipped and marked. Header tag 0xD2; version 1
// images (one transform over the power-of-two crop) still extract.
// ---------------------------------------------------------------------------
function haar2x2(a, b, c, d, o, i) { o[i] = (a + b + c + d) / 2; o[i + 1] = (a - b + c - d) / 2; o[i + 2] = (a + b - c - d) / 2; o[i + 3] = (a - b - c + d) / 2; }
const Q = [[0, 1, 4, 5], [2, 3, 6, 7], [8, 9, 12, 13], [10, 11, 14, 15]]; // 2x2 quads of a 4x4 tile
const l1 = new Float64Array(16), ll = new Float64Array(4);
function fwdHaar4(px, out) { // out: [LL2, LH2, HL2, HH2, then (LH, HL, HH) of each quad]
  for (let q = 0; q < 4; q++) { const [a, b, c, d] = Q[q]; haar2x2(px[a] - 128, px[b] - 128, px[c] - 128, px[d] - 128, l1, q * 4); ll[q] = l1[q * 4]; }
  haar2x2(ll[0], ll[1], ll[2], ll[3], out, 0);
  for (let q = 0; q < 4; q++) { out[4 + q * 3] = l1[q * 4 + 1]; out[5 + q * 3] = l1[q * 4 + 2]; out[6 + q * 3] = l1[q * 4 + 3]; }
}
function invHaar4(co, out) {
  const LL = co[0], LH = co[1], HL = co[2], HH = co[3];
  const lls = [(LL + LH + HL + HH) / 2, (LL - LH + HL - HH) / 2, (LL + LH - HL - HH) / 2, (LL - LH - HL + HH) / 2];
  for (let q = 0; q < 4; q++) {
    const A = lls[q], B = co[4 + q * 3], C = co[5 + q * 3], D = co[6 + q * 3];
    const [a, b, c, d] = Q[q];
    out[a] = (A + B + C + D) / 2 + 128; out[b] = (A - B + C - D) / 2 + 128; out[c] = (A + B - C - D) / 2 + 128; out[d] = (A - B - C + D) / 2 + 128;
  }
}
const DWT_V2 = makeTileCodec({ size: 4, fwd: fwdHaar4, inv: invHaar4, positions: [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15], tag: 0xd2 });

const DWT_V3 = makeLumaCodec({ size: 4, fwd: fwdHaar4, inv: invHaar4, positions: [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15], tag: 0xd4 });
const DWT_V4 = makeLumaCodec({ size: 4, fwd: fwdHaar4, inv: invHaar4, positions: [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15], tag: 0xd6, flagged: true });

// Version 3 (current): luminance, equal delta on R/G/B, step 8, guard band. Versions 2 and 1 still extract.
export function dwtEmbed(imageData, message, options = {}) { return DWT_V4.embed(imageData, message, { quantStep: options.lumaStep || 8, guard: 2, maxNudge: 4 }); }

export function dwtExtract(imageData, options = {}) {
  const r4 = DWT_V4.extract(imageData, { quantStep: options.lumaStep || 8, guard: 2 });
  if (r4 != null) return r4;
  const r3 = DWT_V3.extract(imageData, { quantStep: options.lumaStep || 8, guard: 2 });
  if (r3 != null) return r3;
  const r = DWT_V2.extract(imageData, { channel: options.channel ?? 1, quantStep: options.quantStep ?? 16 });
  return r != null ? r : dwtExtractV1(imageData, options);
}

export const dwtEmbedV2 = (imageData, message, options = {}) => DWT_V2.embed(imageData, message, { channel: options.channel ?? 1, quantStep: options.quantStep ?? 16 });

export function dwtCapacityBytes(imageData) { return Math.max(0, Math.floor((DWT_V4.rawCapacityBits(imageData, { guard: 2 }) - 32) / 8)); }

/** Legacy (version 1) embedder, kept for backward-compatibility tests. */
export const dwtEmbedLegacy = (imageData, message, options = {}) => dwtEmbedV1(imageData, message, options);

/**
 * Analyze DWT embedding capacity
 * @param {number} width - Image width
 * @param {number} height - Image height
 * @param {Object} options - Analysis options
 * @returns {Object} Analysis results
 */
export function analyzeDWTCapacity(width, height, options = {}) {
  const { levels = 2, threshold = 10 } = options;
  
  const adjustedWidth = Math.pow(2, Math.floor(Math.log2(width)));
  const adjustedHeight = Math.pow(2, Math.floor(Math.log2(height)));
  
  // Estimate coefficient count (approximation)
  let totalCoeffs = 0;
  let currentWidth = adjustedWidth;
  let currentHeight = adjustedHeight;
  
  for (let level = 0; level < levels; level++) {
    currentWidth /= 2;
    currentHeight /= 2;
    totalCoeffs += currentWidth * currentHeight * 3; // LH, HL, HH bands
  }
  
  // Estimate significant coefficients (roughly 15-30% are significant)
  const significantCoeffs = Math.floor(totalCoeffs * 0.2);
  const maxBits = significantCoeffs;
  const maxBytes = Math.floor((maxBits - 32) / 8);
  
  return {
    adjustedDimensions: [adjustedWidth, adjustedHeight],
    decompositionLevels: levels,
    totalCoefficients: totalCoeffs,
    significantCoefficients: significantCoeffs,
    maxBits,
    maxBytes,
    qualityImpact: 'Low',
    robustness: 'High',
    detectionResistance: 'Very Good',
    recommendedUse: 'High-security applications requiring robustness'
  };
}
/** Version-3 embedder (luminance, marker pixels), kept for backward-compatibility tests. */
export const dwtEmbedV3 = (imageData, message) => DWT_V3.embed(imageData, message, { quantStep: 8, guard: 2, maxNudge: 4 });
