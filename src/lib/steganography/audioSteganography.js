/**
 * Audio Steganography Module
 * Implements LSB steganography for audio files (WAV, MP3)
 * Supports real-time processing and high-quality audio preservation
 */

/**
 * Parse WAV file header
 * @param {ArrayBuffer} audioData - WAV file data
 * @returns {Object} WAV file information
 */
function parseWAVHeader(audioData) {
  const view = new DataView(audioData);
  
  // Check RIFF header
  const riffHeader = String.fromCharCode(...new Uint8Array(audioData, 0, 4));
  if (riffHeader !== 'RIFF') {
    throw new Error('Invalid WAV file: Missing RIFF header');
  }
  
  // Check WAVE header
  const waveHeader = String.fromCharCode(...new Uint8Array(audioData, 8, 4));
  if (waveHeader !== 'WAVE') {
    throw new Error('Invalid WAV file: Missing WAVE header');
  }
  
  let offset = 12;
  let formatChunk = null;
  let dataChunk = null;
  
  // Parse chunks
  while (offset < view.byteLength - 8) {
    const chunkId = String.fromCharCode(...new Uint8Array(audioData, offset, 4));
    const chunkSize = view.getUint32(offset + 4, true);
    
    if (chunkId === 'fmt ') {
      formatChunk = {
        audioFormat: view.getUint16(offset + 8, true),
        numChannels: view.getUint16(offset + 10, true),
        sampleRate: view.getUint32(offset + 12, true),
        byteRate: view.getUint32(offset + 16, true),
        blockAlign: view.getUint16(offset + 20, true),
        bitsPerSample: view.getUint16(offset + 22, true)
      };
    } else if (chunkId === 'data') {
      dataChunk = {
        offset: offset + 8,
        size: chunkSize
      };
      break;
    }
    
    offset += 8 + chunkSize;
    if (chunkSize % 2 === 1) offset++; // Pad to even byte boundary
  }
  
  if (!formatChunk || !dataChunk) {
    throw new Error('Invalid WAV file: Missing required chunks');
  }
  
  return {
    format: formatChunk,
    data: dataChunk,
    headerSize: dataChunk.offset,
    totalSize: view.byteLength
  };
}

/**
 * Extract audio samples from WAV data
 * @param {ArrayBuffer} audioData - WAV file data
 * @param {Object} wavInfo - WAV file information
 * @returns {Array} Audio samples
 */
function extractAudioSamples(audioData, wavInfo) {
  const view = new DataView(audioData);
  const samples = [];
  const { format, data } = wavInfo;
  const bytesPerSample = format.bitsPerSample / 8;
  const numSamples = data.size / (format.numChannels * bytesPerSample);
  
  for (let i = 0; i < numSamples; i++) {
    for (let channel = 0; channel < format.numChannels; channel++) {
      const sampleOffset = data.offset + (i * format.numChannels + channel) * bytesPerSample;
      
      let sample;
      if (format.bitsPerSample === 8) {
        sample = view.getUint8(sampleOffset) - 128; // Convert to signed
      } else if (format.bitsPerSample === 16) {
        sample = view.getInt16(sampleOffset, true);
      } else if (format.bitsPerSample === 24) {
        // 24-bit samples are stored as 3 bytes
        const byte1 = view.getUint8(sampleOffset);
        const byte2 = view.getUint8(sampleOffset + 1);
        const byte3 = view.getUint8(sampleOffset + 2);
        sample = (byte3 << 16) | (byte2 << 8) | byte1;
        if (sample >= 0x800000) sample -= 0x1000000; // Convert to signed
      } else if (format.bitsPerSample === 32) {
        sample = view.getInt32(sampleOffset, true);
      }
      
      samples.push(sample);
    }
  }
  
  return samples;
}

/**
 * Create WAV file from samples
 * @param {Array} samples - Audio samples
 * @param {Object} format - Audio format info
 * @returns {ArrayBuffer} WAV file data
 */
function createWAVFromSamples(samples, format) {
  const bytesPerSample = format.bitsPerSample / 8;
  const dataSize = samples.length * bytesPerSample;
  const fileSize = 44 + dataSize; // Standard WAV header is 44 bytes
  
  const buffer = new ArrayBuffer(fileSize);
  const view = new DataView(buffer);
  const uint8View = new Uint8Array(buffer);
  
  // RIFF header
  uint8View.set([0x52, 0x49, 0x46, 0x46], 0); // "RIFF"
  view.setUint32(4, fileSize - 8, true); // File size - 8
  uint8View.set([0x57, 0x41, 0x56, 0x45], 8); // "WAVE"
  
  // Format chunk
  uint8View.set([0x66, 0x6D, 0x74, 0x20], 12); // "fmt "
  view.setUint32(16, 16, true); // Format chunk size
  view.setUint16(20, format.audioFormat, true);
  view.setUint16(22, format.numChannels, true);
  view.setUint32(24, format.sampleRate, true);
  view.setUint32(28, format.byteRate, true);
  view.setUint16(32, format.blockAlign, true);
  view.setUint16(34, format.bitsPerSample, true);
  
  // Data chunk
  uint8View.set([0x64, 0x61, 0x74, 0x61], 36); // "data"
  view.setUint32(40, dataSize, true);
  
  // Write samples
  let offset = 44;
  for (const sample of samples) {
    if (format.bitsPerSample === 8) {
      view.setUint8(offset, sample + 128); // Convert to unsigned
      offset += 1;
    } else if (format.bitsPerSample === 16) {
      view.setInt16(offset, sample, true);
      offset += 2;
    } else if (format.bitsPerSample === 24) {
      const unsignedSample = sample < 0 ? sample + 0x1000000 : sample;
      view.setUint8(offset, unsignedSample & 0xFF);
      view.setUint8(offset + 1, (unsignedSample >> 8) & 0xFF);
      view.setUint8(offset + 2, (unsignedSample >> 16) & 0xFF);
      offset += 3;
    } else if (format.bitsPerSample === 32) {
      view.setInt32(offset, sample, true);
      offset += 4;
    }
  }
  
  return buffer;
}

/**
 * Embed message in audio using LSB steganography
 * @param {ArrayBuffer} audioData - Original audio data
 * @param {string} message - Message to embed
 * @param {Object} options - Configuration options
 * @returns {ArrayBuffer} Modified audio data
 */
export function audioLSBEmbed(audioData, message, options = {}) {
  const {
    channel = 0, // Channel to use (0 = left, 1 = right, -1 = all channels)
    lsbDepth = 1, // Number of LSBs to use (1-4)
    skipSamples = 1000 // Skip first N samples to avoid header artifacts
  } = options;
  
  // Parse WAV file
  const wavInfo = parseWAVHeader(audioData);
  
  if (wavInfo.format.bitsPerSample < 16) {
    throw new Error('Audio must be at least 16-bit for steganography');
  }
  
  // Extract samples
  const samples = extractAudioSamples(audioData, wavInfo);
  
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
  
  // Calculate embedding capacity
  const usableChannels = channel === -1 ? wavInfo.format.numChannels : 1;
  const samplesPerChannel = Math.floor(samples.length / wavInfo.format.numChannels);
  const usableSamples = samplesPerChannel - skipSamples;
  const capacity = usableSamples * usableChannels * lsbDepth;
  
  if (binaryData.length > capacity) {
    throw new Error(`Message too large. Capacity: ${Math.floor((capacity - 32) / 8)} bytes`);
  }
  
  // Create mask for LSB manipulation
  const lsbMask = (1 << lsbDepth) - 1;
  const clearMask = ~lsbMask;
  
  // Embed data
  let bitIndex = 0;
  const modifiedSamples = [...samples];
  
  for (let sampleIndex = skipSamples * wavInfo.format.numChannels; sampleIndex < samples.length && bitIndex < binaryData.length; sampleIndex++) {
    const currentChannel = sampleIndex % wavInfo.format.numChannels;
    
    // Skip if we're targeting a specific channel and this isn't it
    if (channel !== -1 && currentChannel !== channel) {
      continue;
    }
    
    // Extract bits for this sample
    let bitsToEmbed = 0;
    for (let bit = 0; bit < lsbDepth && bitIndex < binaryData.length; bit++) {
      if (binaryData[bitIndex] === '1') {
        bitsToEmbed |= (1 << bit);
      }
      bitIndex++;
    }
    
    // Modify sample
    const originalSample = modifiedSamples[sampleIndex];
    const clearedSample = originalSample & clearMask;
    modifiedSamples[sampleIndex] = clearedSample | bitsToEmbed;
  }
  
  // Create new WAV file
  return createWAVFromSamples(modifiedSamples, wavInfo.format);
}

/**
 * Extract message from audio using LSB steganography
 * @param {ArrayBuffer} audioData - Modified audio data
 * @param {Object} options - Configuration options
 * @returns {string} Extracted message
 */
export function audioLSBExtract(audioData, options = {}) {
  const {
    channel = 0,
    lsbDepth = 1,
    skipSamples = 1000
  } = options;
  
  // Parse WAV file
  const wavInfo = parseWAVHeader(audioData);

  // Extract samples
  const samples = extractAudioSamples(audioData, wavInfo);

  // Read the embedded bit stream continuously, exactly mirroring the embed order
  // (header + message packed as one stream, lsbDepth bits per qualifying sample,
  // bit 0 = LSB first). This avoids the sample-alignment bug that occurred when
  // 32 was not a multiple of lsbDepth.
  let bits = '';
  let messageLength = null;
  let totalBitsNeeded = 32; // until the length header is parsed

  for (let sampleIndex = skipSamples * wavInfo.format.numChannels; sampleIndex < samples.length; sampleIndex++) {
    const currentChannel = sampleIndex % wavInfo.format.numChannels;

    if (channel !== -1 && currentChannel !== channel) {
      continue;
    }

    const sample = samples[sampleIndex];
    for (let bit = 0; bit < lsbDepth; bit++) {
      bits += (sample >> bit) & 1;
    }

    if (messageLength === null && bits.length >= 32) {
      messageLength = parseInt(bits.substring(0, 32), 2);
      if (messageLength <= 0 || messageLength > 100000) {
        throw new Error('Invalid message length detected');
      }
      totalBitsNeeded = 32 + messageLength * 8;
    }

    if (messageLength !== null && bits.length >= totalBitsNeeded) {
      break;
    }
  }

  if (messageLength === null) {
    throw new Error('Invalid message length detected');
  }

  // Slice out the message bits (skip the 32-bit header)
  const messageBinary = bits.substring(32, 32 + messageLength * 8);

  // Convert binary to bytes
  const messageBytes = [];
  for (let i = 0; i < messageBinary.length; i += 8) {
    if (i + 7 < messageBinary.length) {
      const byte = parseInt(messageBinary.substring(i, i + 8), 2);
      messageBytes.push(byte);
    }
  }
  
  // Decode message
  try {
    const extractedBytes = new Uint8Array(messageBytes.slice(0, messageLength));
    return new TextDecoder().decode(extractedBytes);
  } catch (error) {
    throw new Error('Failed to decode extracted message');
  }
}

/**
 * Analyze audio capacity for steganography
 * @param {ArrayBuffer} audioData - Audio file data
 * @param {Object} options - Analysis options
 * @returns {Object} Capacity analysis
 */
export function analyzeAudioCapacity(audioData, options = {}) {
  const { lsbDepth = 1, skipSamples = 1000 } = options;
  
  try {
    const wavInfo = parseWAVHeader(audioData);
    const samples = extractAudioSamples(audioData, wavInfo);
    
    const samplesPerChannel = Math.floor(samples.length / wavInfo.format.numChannels);
    const usableSamples = samplesPerChannel - skipSamples;
    const capacityPerChannel = usableSamples * lsbDepth;
    const totalCapacity = capacityPerChannel * wavInfo.format.numChannels;
    const maxBytes = Math.floor((totalCapacity - 32) / 8); // Account for header
    
    return {
      audioInfo: {
        sampleRate: wavInfo.format.sampleRate,
        channels: wavInfo.format.numChannels,
        bitsPerSample: wavInfo.format.bitsPerSample,
        duration: samplesPerChannel / wavInfo.format.sampleRate,
        totalSamples: samples.length
      },
      capacity: {
        totalBits: totalCapacity,
        maxBytes,
        capacityPerChannel: Math.floor((capacityPerChannel - 16) / 8),
        usableSamples
      },
      recommendations: {
        qualityImpact: lsbDepth === 1 ? 'Minimal' : lsbDepth <= 2 ? 'Low' : 'Noticeable',
        detectionRisk: lsbDepth === 1 ? 'Low' : 'Moderate',
        recommendedLSBDepth: 1
      }
    };
  } catch (error) {
    return {
      error: error.message,
      supported: false
    };
  }
}

/**
 * Generate audio waveform data for visualization
 * @param {ArrayBuffer} audioData - Audio file data
 * @param {number} width - Desired waveform width in pixels
 * @returns {Array} Waveform data points
 */
export function generateAudioWaveform(audioData, width = 800) {
  try {
    const wavInfo = parseWAVHeader(audioData);
    const samples = extractAudioSamples(audioData, wavInfo);
    
    const samplesPerPixel = Math.floor(samples.length / wavInfo.format.numChannels / width);
    const waveform = [];
    
    for (let i = 0; i < width; i++) {
      let min = 0;
      let max = 0;
      
      const startSample = i * samplesPerPixel * wavInfo.format.numChannels;
      const endSample = Math.min(startSample + samplesPerPixel * wavInfo.format.numChannels, samples.length);
      
      // Process all channels for this pixel
      for (let sampleIndex = startSample; sampleIndex < endSample; sampleIndex += wavInfo.format.numChannels) {
        // Take first channel value
        const sample = samples[sampleIndex];
        min = Math.min(min, sample);
        max = Math.max(max, sample);
      }
      
      // Normalize to 0-1 range
      const maxValue = Math.pow(2, wavInfo.format.bitsPerSample - 1);
      waveform.push({
        min: min / maxValue,
        max: max / maxValue
      });
    }
    
    return waveform;
  } catch (error) {
    throw new Error(`Failed to generate waveform: ${error.message}`);
  }
}