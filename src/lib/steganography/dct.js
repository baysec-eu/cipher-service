import { makeTileCodec, makeLumaCodec } from './clipAware.js';

/**
 * DCT-based Steganography
 * Implements Discrete Cosine Transform domain embedding
 * Particularly effective for JPEG images and compression-resistant steganography
 * Based on 2024-2025 research in transform domain techniques
 */

/**
 * 1D DCT (Discrete Cosine Transform)
 * @param {Array} data - Input data array
 * @returns {Array} DCT coefficients
 */
function dct1D(data) {
  const N = data.length;
  const result = new Array(N);
  
  for (let k = 0; k < N; k++) {
    let sum = 0;
    for (let n = 0; n < N; n++) {
      sum += data[n] * Math.cos((Math.PI * k * (2 * n + 1)) / (2 * N));
    }
    const coefficient = k === 0 ? Math.sqrt(1 / N) : Math.sqrt(2 / N);
    result[k] = coefficient * sum;
  }
  
  return result;
}

/**
 * 1D Inverse DCT
 * @param {Array} coeffs - DCT coefficients
 * @returns {Array} Reconstructed data
 */
function idct1D(coeffs) {
  const N = coeffs.length;
  const result = new Array(N);
  
  for (let n = 0; n < N; n++) {
    let sum = 0;
    for (let k = 0; k < N; k++) {
      const coefficient = k === 0 ? Math.sqrt(1 / N) : Math.sqrt(2 / N);
      sum += coefficient * coeffs[k] * Math.cos((Math.PI * k * (2 * n + 1)) / (2 * N));
    }
    result[n] = sum;
  }
  
  return result;
}

/**
 * 2D DCT for 8x8 blocks
 * @param {Array} block - 8x8 pixel block
 * @returns {Array} 8x8 DCT coefficient block
 */
function dct2D(block) {
  const size = 8;
  const result = Array(size).fill().map(() => Array(size).fill(0));
  
  for (let u = 0; u < size; u++) {
    for (let v = 0; v < size; v++) {
      let sum = 0;
      
      for (let x = 0; x < size; x++) {
        for (let y = 0; y < size; y++) {
          const pixel = block[x][y] - 128; // Center around 0
          const cosU = Math.cos(((2 * x + 1) * u * Math.PI) / (2 * size));
          const cosV = Math.cos(((2 * y + 1) * v * Math.PI) / (2 * size));
          sum += pixel * cosU * cosV;
        }
      }
      
      const cu = u === 0 ? 1 / Math.sqrt(2) : 1;
      const cv = v === 0 ? 1 / Math.sqrt(2) : 1;
      result[u][v] = (cu * cv / 4) * sum;
    }
  }
  
  return result;
}

/**
 * 2D Inverse DCT for 8x8 blocks
 * @param {Array} coeffs - 8x8 DCT coefficients
 * @returns {Array} 8x8 reconstructed pixel block
 */
function idct2D(coeffs) {
  const size = 8;
  const result = Array(size).fill().map(() => Array(size).fill(0));
  
  for (let x = 0; x < size; x++) {
    for (let y = 0; y < size; y++) {
      let sum = 0;
      
      for (let u = 0; u < size; u++) {
        for (let v = 0; v < size; v++) {
          const cu = u === 0 ? 1 / Math.sqrt(2) : 1;
          const cv = v === 0 ? 1 / Math.sqrt(2) : 1;
          const cosU = Math.cos(((2 * x + 1) * u * Math.PI) / (2 * size));
          const cosV = Math.cos(((2 * y + 1) * v * Math.PI) / (2 * size));
          sum += cu * cv * coeffs[u][v] * cosU * cosV;
        }
      }
      
      result[x][y] = Math.round(sum / 4 + 128); // Shift back and round
      result[x][y] = Math.max(0, Math.min(255, result[x][y])); // Clamp
    }
  }
  
  return result;
}

/**
 * Get zigzag order indices for 8x8 block
 * @returns {Array} Array of [row, col] indices in zigzag order
 */
function getZigzagOrder() {
  return [
    [0,0], [0,1], [1,0], [2,0], [1,1], [0,2], [0,3], [1,2],
    [2,1], [3,0], [4,0], [3,1], [2,2], [1,3], [0,4], [0,5],
    [1,4], [2,3], [3,2], [4,1], [5,0], [6,0], [5,1], [4,2],
    [3,3], [2,4], [1,5], [0,6], [0,7], [1,6], [2,5], [3,4],
    [4,3], [5,2], [6,1], [7,0], [7,1], [6,2], [5,3], [4,4],
    [3,5], [2,6], [1,7], [2,7], [3,6], [4,5], [5,4], [6,3],
    [7,2], [7,3], [6,4], [5,5], [4,6], [3,7], [4,7], [5,6],
    [6,5], [7,4], [7,5], [6,6], [5,7], [6,7], [7,6], [7,7]
  ];
}

/**
 * Select DCT coefficients suitable for embedding
 * Avoids DC and low-frequency AC coefficients
 * @param {Array} zigzagOrder - Zigzag indices
 * @returns {Array} Selected coefficient positions
 */
function selectEmbeddingCoefficients(zigzagOrder) {
  // Skip DC (position 0) and first few AC coefficients
  // Focus on mid-frequency coefficients for good imperceptibility/robustness balance
  return zigzagOrder.slice(8, 48); // Use positions 8-47 in zigzag order
}

/**
 * Quantize DCT coefficient for embedding
 * @param {number} coeff - DCT coefficient
 * @param {number} quantStep - Quantization step
 * @returns {number} Quantized coefficient
 */
function quantizeCoeff(coeff, quantStep = 8) {
  return Math.round(coeff / quantStep) * quantStep;
}

/**
 * Embed bit into DCT coefficient using quantization-based method
 * @param {number} coeff - Original coefficient
 * @param {number} bit - Bit to embed (0 or 1)
 * @param {number} quantStep - Quantization step
 * @returns {number} Modified coefficient
 */
function embedBitInCoeff(coeff, bit, quantStep = 8) {
  const quantized = quantizeCoeff(coeff, quantStep);
  const remainder = Math.abs(quantized) % (quantStep * 2);
  
  let newCoeff;
  if (bit === 1) {
    // Make remainder >= quantStep
    if (remainder < quantStep) {
      newCoeff = quantized >= 0 ? quantized + quantStep : quantized - quantStep;
    } else {
      newCoeff = quantized;
    }
  } else {
    // Make remainder < quantStep
    if (remainder >= quantStep) {
      newCoeff = quantized >= 0 ? quantized - quantStep : quantized + quantStep;
    } else {
      newCoeff = quantized;
    }
  }
  
  return newCoeff;
}

/**
 * Extract bit from DCT coefficient
 * @param {number} coeff - DCT coefficient
 * @param {number} quantStep - Quantization step
 * @returns {number} Extracted bit (0 or 1)
 */
function extractBitFromCoeff(coeff, quantStep = 8) {
  const quantized = quantizeCoeff(coeff, quantStep);
  const remainder = Math.abs(quantized) % (quantStep * 2);
  return remainder >= quantStep ? 1 : 0;
}

/**
 * Convert image to 8x8 blocks
 * @param {Uint8Array} pixels - Image pixels
 * @param {number} width - Image width
 * @param {number} height - Image height
 * @param {number} channel - Channel index (0=R, 1=G, 2=B)
 * @returns {Array} Array of 8x8 blocks
 */
function imageToBlocks(pixels, width, height, channel) {
  const blocks = [];
  const blocksPerRow = Math.floor(width / 8);
  const blocksPerCol = Math.floor(height / 8);
  
  for (let blockRow = 0; blockRow < blocksPerCol; blockRow++) {
    for (let blockCol = 0; blockCol < blocksPerRow; blockCol++) {
      const block = Array(8).fill().map(() => Array(8).fill(0));
      
      for (let y = 0; y < 8; y++) {
        for (let x = 0; x < 8; x++) {
          const pixelRow = blockRow * 8 + y;
          const pixelCol = blockCol * 8 + x;
          const pixelIndex = (pixelRow * width + pixelCol) * 4 + channel;
          block[y][x] = pixels[pixelIndex];
        }
      }
      
      blocks.push({ block, row: blockRow, col: blockCol });
    }
  }
  
  return blocks;
}

/**
 * Convert blocks back to image
 * @param {Array} blocks - Array of 8x8 blocks
 * @param {Uint8Array} originalPixels - Original pixel data
 * @param {number} width - Image width
 * @param {number} height - Image height
 * @param {number} channel - Channel index
 * @returns {Uint8Array} Modified pixel data
 */
function blocksToImage(blocks, originalPixels, width, height, channel) {
  const result = new Uint8Array(originalPixels);
  
  for (const { block, row, col } of blocks) {
    for (let y = 0; y < 8; y++) {
      for (let x = 0; x < 8; x++) {
        const pixelRow = row * 8 + y;
        const pixelCol = col * 8 + x;
        
        if (pixelRow < height && pixelCol < width) {
          const pixelIndex = (pixelRow * width + pixelCol) * 4 + channel;
          result[pixelIndex] = block[y][x];
        }
      }
    }
  }
  
  return result;
}

/**
 * Embed message using DCT-based steganography
 * @param {ImageData|Uint8Array} imageData - Image data
 * @param {string} message - Message to embed
 * @param {Object} options - Configuration options
 * @returns {Uint8Array} Modified image data
 */
function dctEmbedV1(imageData, message, options = {}) {
  const {
    channel = 1, // Green channel by default
    quantStep = 8,
    skipBlocks = 0 // Skip first N blocks for randomization
  } = options;

  const pixels = imageData.data ? new Uint8Array(imageData.data) : new Uint8Array(imageData);
  const width = imageData.width || Math.sqrt(pixels.length / 4);
  const height = imageData.height || Math.sqrt(pixels.length / 4);
  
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
  
  // Convert image to 8x8 blocks
  const blocks = imageToBlocks(pixels, width, height, channel);
  
  // Calculate capacity
  const embeddingCoeffs = selectEmbeddingCoefficients(getZigzagOrder());
  const maxBits = (blocks.length - skipBlocks) * embeddingCoeffs.length;
  
  if (binaryData.length > maxBits) {
    throw new Error(`Message too large. Maximum capacity: ${Math.floor((maxBits - 32) / 8)} bytes`);
  }
  
  // Embed data in DCT coefficients
  let bitIndex = 0;
  const zigzagOrder = getZigzagOrder();
  const embeddingPositions = selectEmbeddingCoefficients(zigzagOrder);
  
  for (let blockIndex = skipBlocks; blockIndex < blocks.length && bitIndex < binaryData.length; blockIndex++) {
    const { block } = blocks[blockIndex];
    
    // Apply DCT
    const dctCoeffs = dct2D(block);
    
    // Embed bits in selected coefficients
    for (const [u, v] of embeddingPositions) {
      if (bitIndex >= binaryData.length) break;
      
      const bit = parseInt(binaryData[bitIndex]);
      dctCoeffs[u][v] = embedBitInCoeff(dctCoeffs[u][v], bit, quantStep);
      bitIndex++;
    }
    
    // Apply inverse DCT
    blocks[blockIndex].block = idct2D(dctCoeffs);
  }
  
  // Convert blocks back to image
  return blocksToImage(blocks, pixels, width, height, channel);
}

/**
 * Extract message using DCT-based steganography
 * @param {ImageData|Uint8Array} imageData - Image data
 * @param {Object} options - Configuration options
 * @returns {string} Extracted message
 */
function dctExtractV1(imageData, options = {}) {
  const {
    channel = 1, // Green channel by default
    quantStep = 8,
    skipBlocks = 0
  } = options;

  const pixels = imageData.data ? new Uint8Array(imageData.data) : new Uint8Array(imageData);
  const width = imageData.width || Math.sqrt(pixels.length / 4);
  const height = imageData.height || Math.sqrt(pixels.length / 4);
  
  // Convert image to 8x8 blocks
  const blocks = imageToBlocks(pixels, width, height, channel);
  
  // Extract length header (32 bits)
  let binaryData = '';
  let bitIndex = 0;
  const zigzagOrder = getZigzagOrder();
  const embeddingPositions = selectEmbeddingCoefficients(zigzagOrder);
  
  // Extract header
  for (let blockIndex = skipBlocks; blockIndex < blocks.length && binaryData.length < 32; blockIndex++) {
    const { block } = blocks[blockIndex];
    const dctCoeffs = dct2D(block);
    
    for (const [u, v] of embeddingPositions) {
      if (binaryData.length >= 32) break;
      
      const bit = extractBitFromCoeff(dctCoeffs[u][v], quantStep);
      binaryData += bit;
    }
  }
  
  // Parse message length
  const messageLength = parseInt(binaryData.substring(0, 32), 2);
  
  if (messageLength <= 0 || messageLength > 1000000) {
    throw new Error('Invalid message length detected. Image may not contain embedded data.');
  }
  
  // Extract message data
  binaryData = '';
  const totalBitsNeeded = messageLength * 8;
  
  for (let blockIndex = skipBlocks; blockIndex < blocks.length && binaryData.length < totalBitsNeeded; blockIndex++) {
    const { block } = blocks[blockIndex];
    const dctCoeffs = dct2D(block);
    
    // Skip header bits for this block
    let coeffIndex = 0;
    const bitsToSkipInThisBlock = Math.max(0, 32 - (blockIndex - skipBlocks) * embeddingPositions.length);
    
    for (const [u, v] of embeddingPositions) {
      if (coeffIndex < bitsToSkipInThisBlock) {
        coeffIndex++;
        continue;
      }
      
      if (binaryData.length >= totalBitsNeeded) break;
      
      const bit = extractBitFromCoeff(dctCoeffs[u][v], quantStep);
      binaryData += bit;
      coeffIndex++;
    }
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
// Version 2 (clip-aware, see clipAware.js): same transform, coefficient positions
// and parity rule as version 1; tiles that would clip are skipped in a way the
// extractor recomputes; header tag 0xD1. Version 1 images still extract.
// ---------------------------------------------------------------------------
const C8 = (() => { const c = new Float64Array(64); for (let u = 0; u < 8; u++) for (let x = 0; x < 8; x++) c[u * 8 + x] = (u === 0 ? Math.SQRT1_2 : 1) / 2 * Math.cos(((2 * x + 1) * u * Math.PI) / 16); return c; })();
const tmp64 = new Float64Array(64);
function fdct(px, out) { // px row-major (row = first index), centred by -128; same as dct2D
  for (let u = 0; u < 8; u++) for (let y = 0; y < 8; y++) { let s = 0; for (let x = 0; x < 8; x++) s += C8[u * 8 + x] * (px[x * 8 + y] - 128); tmp64[u * 8 + y] = s; }
  for (let u = 0; u < 8; u++) for (let v = 0; v < 8; v++) { let s = 0; for (let y = 0; y < 8; y++) s += C8[v * 8 + y] * tmp64[u * 8 + y]; out[u * 8 + v] = s; }
}
function idct(co, out) { // real-valued pixels, no rounding / clamping
  for (let x = 0; x < 8; x++) for (let v = 0; v < 8; v++) { let s = 0; for (let u = 0; u < 8; u++) s += C8[u * 8 + x] * co[u * 8 + v]; tmp64[x * 8 + v] = s; }
  for (let x = 0; x < 8; x++) for (let y = 0; y < 8; y++) { let s = 0; for (let v = 0; v < 8; v++) s += C8[v * 8 + y] * tmp64[x * 8 + v]; out[x * 8 + y] = s + 128; }
}
const DCT_V2 = makeTileCodec({ size: 8, fwd: fdct, inv: idct, positions: selectEmbeddingCoefficients(getZigzagOrder()).map(([u, v]) => u * 8 + v), tag: 0xd1 });

const DCT_V3 = makeLumaCodec({ size: 8, fwd: fdct, inv: idct, positions: selectEmbeddingCoefficients(getZigzagOrder()).map(([u, v]) => u * 8 + v), tag: 0xd3 });
const DCT_V4 = makeLumaCodec({ size: 8, fwd: fdct, inv: idct, positions: selectEmbeddingCoefficients(getZigzagOrder()).map(([u, v]) => u * 8 + v), tag: 0xd5, flagged: true });

// Version 3 (current): luminance, equal delta on R/G/B (grey stays grey), quantisation step 8,
// guard band instead of 0/255 markers. Versions 2 (green channel) and 1 still extract.
export function dctEmbed(imageData, message, options = {}) { return DCT_V4.embed(imageData, message, { quantStep: options.lumaStep || 8, guard: 2, maxNudge: 4 }); }

export function dctExtract(imageData, options = {}) {
  const r4 = DCT_V4.extract(imageData, { quantStep: options.lumaStep || 8, guard: 2 });
  if (r4 != null) return r4;
  const r3 = DCT_V3.extract(imageData, { quantStep: options.lumaStep || 8, guard: 2 });
  if (r3 != null) return r3;
  const r = DCT_V2.extract(imageData, options);
  return r != null ? r : dctExtractV1(imageData, options); // images made before the clip-aware version
}

/** Version-2 (green channel) embedder, kept for backward-compatibility tests. */
export const dctEmbedV2 = (imageData, message, options = {}) => DCT_V2.embed(imageData, message, options);

/** Upper bound of version-2 capacity in bytes for this image (tiles holding 0 / 255 excluded). */
export function dctCapacityBytes(imageData) { return Math.max(0, Math.floor((DCT_V4.rawCapacityBits(imageData, { guard: 2 }) - 32) / 8)); }

/** Legacy (version 1) embedder, kept for backward-compatibility tests. */
export const dctEmbedLegacy = (imageData, message, options = {}) => dctEmbedV1(imageData, message, options);

/**
 * Analyze DCT embedding capacity and quality
 * @param {number} width - Image width
 * @param {number} height - Image height
 * @param {Object} options - Analysis options
 * @returns {Object} Analysis results
 */
export function analyzeDCTCapacity(width, height, options = {}) {
  const { skipBlocks = 0 } = options;
  
  const blocksPerRow = Math.floor(width / 8);
  const blocksPerCol = Math.floor(height / 8);
  const totalBlocks = blocksPerRow * blocksPerCol;
  const usableBlocks = totalBlocks - skipBlocks;
  
  const embeddingCoeffs = selectEmbeddingCoefficients(getZigzagOrder());
  const maxBits = usableBlocks * embeddingCoeffs.length;
  const maxBytes = Math.floor((maxBits - 32) / 8);
  
  return {
    totalBlocks,
    usableBlocks,
    coefficientsPerBlock: embeddingCoeffs.length,
    maxBits,
    maxBytes,
    qualityImpact: 'Low to Moderate',
    compressionResistance: 'High',
    detectionResistance: 'Good',
    recommendedUse: 'JPEG images and compression-resistant embedding'
  };
}
/** Version-3 embedder (luminance, marker pixels), kept for backward-compatibility tests. */
export const dctEmbedV3 = (imageData, message) => DCT_V3.embed(imageData, message, { quantStep: 8, guard: 2, maxNudge: 4 });
