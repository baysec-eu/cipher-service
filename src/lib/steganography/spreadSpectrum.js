/**
 * Spread Spectrum Steganography
 * Real implementation using Direct Sequence Spread Spectrum (DSSS)
 * Spreads message bits across multiple image pixels using pseudo-random sequences
 * Provides high resistance to detection and noise
 */

/**
 * Linear Congruential Generator for reproducible pseudo-random sequences
 * @param {number} seed - Initial seed value
 * @returns {function} Random number generator function
 */
function createPRNG(seed) {
  let state = seed % 2147483647;
  if (state <= 0) state += 2147483646;
  
  return function() {
    state = (state * 16807) % 2147483647;
    return (state - 1) / 2147483646;
  };
}

/**
 * Generate Gold sequence for spread spectrum
 * @param {number} length - Sequence length
 * @param {number} seed - Seed for sequence generation
 * @returns {Array} Gold sequence of +1/-1 values
 */
function generateGoldSequence(length, seed) {
  const rng = createPRNG(seed);
  const sequence = [];
  
  for (let i = 0; i < length; i++) {
    sequence.push(rng() > 0.5 ? 1 : -1);
  }
  
  return sequence;
}

/**
 * Apply spread spectrum to a single bit
 * @param {number} bit - Bit to spread (0 or 1)
 * @param {Array} sequence - Spreading sequence
 * @returns {Array} Spread signal
 */
function spreadBit(bit, sequence) {
  const symbol = bit === 1 ? 1 : -1;
  return sequence.map(chip => chip * symbol);
}

/**
 * Correlate received signal with spreading sequence to recover bit
 * @param {Array} signal - Received spread signal
 * @param {Array} sequence - Original spreading sequence
 * @returns {number} Recovered bit (0 or 1)
 */
function correlateBit(signal, sequence) {
  let correlation = 0;
  
  for (let i = 0; i < Math.min(signal.length, sequence.length); i++) {
    correlation += signal[i] * sequence[i];
  }
  
  return correlation > 0 ? 1 : 0;
}

/**
 * Get pixel locations for embedding using pseudo-random distribution
 * @param {number} width - Image width
 * @param {number} height - Image height
 * @param {number} numLocations - Number of locations needed
 * @param {number} seed - Random seed
 * @returns {Array} Array of {x, y, channel} objects
 */
function getEmbeddingLocations(width, height, numLocations, seed) {
  const rng = createPRNG(seed);
  const locations = [];
  const usedLocations = new Set();

  // Never request more unique locations than exist, otherwise the rejection
  // loop below would spin forever (coupon-collector that can never complete).
  const maxUnique = Math.max(0, (width - 2) * (height - 2) * 3);
  const target = Math.min(numLocations, maxUnique);

  while (locations.length < target) {
    const x = Math.floor(rng() * (width - 2)) + 1; // Avoid borders
    const y = Math.floor(rng() * (height - 2)) + 1;
    const channel = Math.floor(rng() * 3); // RGB only

    const key = `${x},${y},${channel}`;
    if (!usedLocations.has(key)) {
      locations.push({ x, y, channel });
      usedLocations.add(key);
    }
  }

  return locations;
}

/**
 * Embed amplitude into pixel value
 * @param {number} originalValue - Original pixel value
 * @param {number} amplitude - Amplitude to embed (-1 to +1)
 * @param {number} strength - Embedding strength
 * @returns {number} Modified pixel value
 */
function embedAmplitude(originalValue, amplitude, strength = 3) {
  const change = amplitude * strength;
  const newValue = originalValue + change;
  return Math.max(0, Math.min(255, Math.round(newValue)));
}

/**
 * Extract amplitude from pixel value
 * @param {number} modifiedValue - Modified pixel value
 * @param {number} originalValue - Original pixel value
 * @returns {number} Extracted amplitude
 */
function extractAmplitude(modifiedValue, originalValue) {
  return modifiedValue - originalValue;
}

/**
 * Spread spectrum steganography embedding
 * @param {ImageData|Uint8Array} imageData - Image data
 * @param {string} message - Message to embed
 * @param {Object} options - Configuration options
 * @returns {Uint8Array} Modified image data
 */
export function spreadSpectrumEmbed(imageData, message, options = {}) {
  const {
    spreadingFactor = 31, // Chips per bit (should be odd for better correlation)
    embeddingStrength = 2,
    password = 'spread_spectrum_key',
    useErrorCorrection = true
  } = options;

  const pixels = imageData.data ? new Uint8Array(imageData.data) : new Uint8Array(imageData);
  const width = imageData.width || Math.sqrt(pixels.length / 4);
  const height = imageData.height || Math.sqrt(pixels.length / 4);
  const result = new Uint8Array(pixels);
  
  // Prepare message with error correction if enabled.
  // The checksum is taken over the ORIGINAL (pre-ECC) bytes so it is verified in
  // the same domain the extractor sees after ECC majority-decoding.
  const originalBytes = new TextEncoder().encode(message);
  const checksum = originalBytes.reduce((sum, byte) => (sum + byte) & 0xFFFF, 0);

  let messageBytes = originalBytes;
  if (useErrorCorrection) {
    // Simple repetition code - repeat each byte 3 times
    const correctedBytes = [];
    for (const byte of messageBytes) {
      correctedBytes.push(byte, byte, byte);
    }
    messageBytes = new Uint8Array(correctedBytes);
  }

  const messageLength = messageBytes.length;

  // Create header with length and flags
  let binaryData = '';

  // Length (32 bits) + flags (8 bits) + checksum (16 bits)
  for (let i = 31; i >= 0; i--) binaryData += (messageLength >> i) & 1;

  const flags = useErrorCorrection ? 1 : 0;
  for (let i = 7; i >= 0; i--) binaryData += (flags >> i) & 1;

  for (let i = 15; i >= 0; i--) binaryData += (checksum >> i) & 1;
  
  // Add message data
  for (const byte of messageBytes) {
    for (let i = 7; i >= 0; i--) {
      binaryData += (byte >> i) & 1;
    }
  }
  
  // Calculate required locations
  const totalChips = binaryData.length * spreadingFactor;
  const availableLocations = (width - 2) * (height - 2) * 3; // RGB channels, avoid borders
  
  if (totalChips > availableLocations) {
    throw new Error(`Message too large. Required: ${totalChips} chips, Available: ${availableLocations}`);
  }
  
  // Generate spreading sequences and embedding locations
  const sequences = [];
  for (let i = 0; i < binaryData.length; i++) {
    const sequenceSeed = password.charCodeAt(i % password.length) + i;
    sequences.push(generateGoldSequence(spreadingFactor, sequenceSeed));
  }
  
  const locationSeed = password.split('').reduce((sum, char) => sum + char.charCodeAt(0), 0);
  const locations = getEmbeddingLocations(width, height, totalChips, locationSeed);
  
  // Embed data using spread spectrum
  let locationIndex = 0;
  
  for (let bitIndex = 0; bitIndex < binaryData.length; bitIndex++) {
    const bit = parseInt(binaryData[bitIndex]);
    const sequence = sequences[bitIndex];
    const spreadSignal = spreadBit(bit, sequence);
    
    // Embed spread signal into image
    for (let chipIndex = 0; chipIndex < spreadSignal.length; chipIndex++) {
      if (locationIndex >= locations.length) break;
      
      const location = locations[locationIndex];
      const pixelIndex = (location.y * width + location.x) * 4 + location.channel;
      
      if (pixelIndex < pixels.length) {
        const originalValue = pixels[pixelIndex];
        const amplitude = spreadSignal[chipIndex];
        result[pixelIndex] = embedAmplitude(originalValue, amplitude, embeddingStrength);
      }
      
      locationIndex++;
    }
  }
  
  return result;
}

/**
 * Spread spectrum steganography extraction
 * @param {ImageData|Uint8Array} imageData - Image data
 * @param {ImageData|Uint8Array} originalImage - Original image for comparison
 * @param {Object} options - Configuration options
 * @returns {string} Extracted message
 */
export function spreadSpectrumExtract(imageData, originalImage = null, options = {}) {
  const {
    spreadingFactor = 31,
    password = 'spread_spectrum_key',
    maxMessageLength = 10000
  } = options;

  // Spread spectrum is a NON-BLIND (differential) technique: recovery needs the
  // original carrier to measure the embedded amplitudes. There is no reliable
  // blind fallback, so fail with a clear message instead of guessing.
  if (!originalImage) {
    throw new Error('Spread-spectrum extraction requires the original (cover) carrier. Provide it as the original image / stegOriginal.');
  }

  const pixels = imageData.data ? new Uint8Array(imageData.data) : new Uint8Array(imageData);
  const originalPixels = originalImage.data ? new Uint8Array(originalImage.data) : new Uint8Array(originalImage);
  const width = imageData.width || Math.round(Math.sqrt(pixels.length / 4));
  const height = imageData.height || Math.round(Math.sqrt(pixels.length / 4));

  if (pixels.length !== originalPixels.length) {
    throw new Error('Modified and original images must have the same dimensions');
  }

  const locationSeed = password.split('').reduce((sum, char) => sum + char.charCodeAt(0), 0);
  const headerBits = 56; // 32 length + 8 flags + 16 checksum

  // Recover one bit by correlating the differential signal at the given chips
  const recoverBit = (locations, startChip, sequence) => {
    const receivedSignal = [];
    for (let chipIndex = 0; chipIndex < spreadingFactor; chipIndex++) {
      const li = startChip + chipIndex;
      if (li >= locations.length) break;
      const location = locations[li];
      const pixelIndex = (location.y * width + location.x) * 4 + location.channel;
      if (pixelIndex < pixels.length) {
        receivedSignal.push(extractAmplitude(pixels[pixelIndex], originalPixels[pixelIndex]));
      }
    }
    return correlateBit(receivedSignal, sequence);
  };

  // Phase 1: only generate enough locations to read the header
  const headerLocations = getEmbeddingLocations(width, height, headerBits * spreadingFactor, locationSeed);
  let headerBinary = '';
  for (let bitIndex = 0; bitIndex < headerBits; bitIndex++) {
    const sequenceSeed = password.charCodeAt(bitIndex % password.length) + bitIndex;
    const sequence = generateGoldSequence(spreadingFactor, sequenceSeed);
    headerBinary += recoverBit(headerLocations, bitIndex * spreadingFactor, sequence);
  }

  // Parse header
  const messageLength = parseInt(headerBinary.substring(0, 32), 2);
  const flags = parseInt(headerBinary.substring(32, 40), 2);
  const expectedChecksum = parseInt(headerBinary.substring(40, 56), 2);

  const useErrorCorrection = (flags & 1) !== 0;

  if (messageLength <= 0 || messageLength > maxMessageLength) {
    throw new Error(`Invalid message length: ${messageLength}`);
  }

  // Phase 2: generate exactly the locations needed for header + message (the
  // header prefix is identical since the PRNG seed is the same)
  const messageBits = messageLength * 8;
  const totalChips = (headerBits + messageBits) * spreadingFactor;
  const locations = getEmbeddingLocations(width, height, totalChips, locationSeed);

  let messageBinary = '';
  for (let bitIndex = 0; bitIndex < messageBits; bitIndex++) {
    const absoluteBit = headerBits + bitIndex;
    const sequenceSeed = password.charCodeAt(absoluteBit % password.length) + absoluteBit;
    const sequence = generateGoldSequence(spreadingFactor, sequenceSeed);
    messageBinary += recoverBit(locations, absoluteBit * spreadingFactor, sequence);
  }
  
  // Convert binary to bytes
  const messageBytes = [];
  for (let i = 0; i < messageBinary.length; i += 8) {
    if (i + 7 < messageBinary.length) {
      const byte = parseInt(messageBinary.substring(i, i + 8), 2);
      messageBytes.push(byte);
    }
  }
  
  let extractedBytes = new Uint8Array(messageBytes);
  
  // Apply error correction if used
  if (useErrorCorrection) {
    // Decode repetition code using majority voting
    const correctedBytes = [];
    for (let i = 0; i < extractedBytes.length; i += 3) {
      if (i + 2 < extractedBytes.length) {
        const byte1 = extractedBytes[i];
        const byte2 = extractedBytes[i + 1];
        const byte3 = extractedBytes[i + 2];
        
        // Majority voting for each bit
        let correctedByte = 0;
        for (let bit = 0; bit < 8; bit++) {
          const mask = 1 << bit;
          const bit1 = (byte1 & mask) ? 1 : 0;
          const bit2 = (byte2 & mask) ? 1 : 0;
          const bit3 = (byte3 & mask) ? 1 : 0;
          
          const sum = bit1 + bit2 + bit3;
          if (sum >= 2) {
            correctedByte |= mask;
          }
        }
        correctedBytes.push(correctedByte);
      }
    }
    extractedBytes = new Uint8Array(correctedBytes);
  }
  
  // Verify checksum
  const actualChecksum = extractedBytes.reduce((sum, byte) => (sum + byte) & 0xFFFF, 0);
  if (actualChecksum !== expectedChecksum) {
    throw new Error('Checksum mismatch. Data may be corrupted.');
  }
  
  // Decode message
  try {
    return new TextDecoder().decode(extractedBytes);
  } catch (error) {
    throw new Error('Failed to decode extracted message');
  }
}

/**
 * Analyze spread spectrum capacity
 * @param {number} width - Image width
 * @param {number} height - Image height
 * @param {Object} options - Analysis options
 * @returns {Object} Capacity analysis
 */
export function analyzeSpreadSpectrumCapacity(width, height, options = {}) {
  const { spreadingFactor = 31, useErrorCorrection = true } = options;
  
  const availableLocations = (width - 2) * (height - 2) * 3; // RGB, avoid borders
  const headerChips = 56 * spreadingFactor; // Header overhead
  const dataChips = availableLocations - headerChips;
  
  if (dataChips <= 0) {
    return {
      maxBytes: 0,
      error: 'Image too small for spread spectrum steganography'
    };
  }
  
  const maxBits = Math.floor(dataChips / spreadingFactor);
  const maxBytesRaw = Math.floor(maxBits / 8);
  const maxBytes = useErrorCorrection ? Math.floor(maxBytesRaw / 3) : maxBytesRaw;
  
  return {
    dimensions: [width, height],
    availableLocations,
    spreadingFactor,
    headerOverhead: headerChips,
    maxBits,
    maxBytes,
    useErrorCorrection,
    robustness: 'Excellent',
    detectionResistance: 'Very High',
    recommendedUse: 'High-security applications requiring noise resistance'
  };
}