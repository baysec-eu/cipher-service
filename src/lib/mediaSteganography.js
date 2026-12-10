/**
 * Unified Media Steganography Service
 * Handles steganography for multiple media formats:
 * Images: JPEG, PNG, WebP, BMP, GIF
 * Audio: WAV, MP3 (converted to WAV for processing)
 * Video: WebM, MP4 (frame-based processing)
 */

import { 
  lsbEmbed, lsbExtract,
  lsbEnhancedEmbed, lsbEnhancedExtract,
  dctEmbed, dctExtract,
  dwtEmbed, dwtExtract,
  adaptiveEmbed, adaptiveExtract,
  spreadSpectrumEmbed, spreadSpectrumExtract
} from './steganography.js';

import { audioLSBEmbed, audioLSBExtract, analyzeAudioCapacity } from './steganography/audioSteganography.js';
import { loadImage, imageToCanvas, imageDataToBlob, generateThumbnail, analyzeImageForSteganography, createComparison } from './imageProcessor.js';

/**
 * Supported media formats and their capabilities
 */
export const SUPPORTED_FORMATS = {
  // Image formats
  'image/jpeg': {
    type: 'image',
    extensions: ['.jpg', '.jpeg'],
    name: 'JPEG',
    lossy: true,
    techniques: ['dct', 'lsb_enhanced', 'adaptive'],
    preferredTechnique: 'dct'
  },
  'image/png': {
    type: 'image',
    extensions: ['.png'],
    name: 'PNG',
    lossy: false,
    techniques: ['lsb', 'lsb_enhanced', 'adaptive', 'dwt', 'spread_spectrum'],
    preferredTechnique: 'lsb_enhanced'
  },
  'image/webp': {
    type: 'image',
    extensions: ['.webp'],
    name: 'WebP',
    lossy: 'both',
    techniques: ['adaptive', 'lsb_enhanced', 'dct'],
    preferredTechnique: 'adaptive'
  },
  'image/bmp': {
    type: 'image',
    extensions: ['.bmp'],
    name: 'BMP',
    lossy: false,
    techniques: ['lsb', 'lsb_enhanced', 'adaptive'],
    preferredTechnique: 'lsb'
  },
  'image/gif': {
    type: 'image',
    extensions: ['.gif'],
    name: 'GIF',
    lossy: true,
    techniques: ['lsb'],
    preferredTechnique: 'lsb',
    limitations: 'Limited color palette'
  },
  
  // Audio formats
  'audio/wav': {
    type: 'audio',
    extensions: ['.wav'],
    name: 'WAV',
    lossy: false,
    techniques: ['audio_lsb'],
    preferredTechnique: 'audio_lsb'
  },
  'audio/mpeg': {
    type: 'audio',
    extensions: ['.mp3'],
    name: 'MP3',
    lossy: true,
    techniques: ['audio_lsb'],
    preferredTechnique: 'audio_lsb',
    processing: 'Convert to WAV for processing'
  },
  
  // Video formats (future implementation)
  'video/webm': {
    type: 'video',
    extensions: ['.webm'],
    name: 'WebM',
    lossy: true,
    techniques: ['frame_based'],
    preferredTechnique: 'frame_based',
    status: 'planned'
  },
  'video/mp4': {
    type: 'video',
    extensions: ['.mp4'],
    name: 'MP4',
    lossy: true,
    techniques: ['frame_based'],
    preferredTechnique: 'frame_based',
    status: 'planned'
  }
};

/**
 * Steganography technique implementations
 */
const TECHNIQUE_MAP = {
  lsb: { embed: lsbEmbed, extract: lsbExtract },
  lsb_enhanced: { embed: lsbEnhancedEmbed, extract: lsbEnhancedExtract },
  dct: { embed: dctEmbed, extract: dctExtract },
  dwt: { embed: dwtEmbed, extract: dwtExtract },
  adaptive: { embed: adaptiveEmbed, extract: adaptiveExtract },
  spread_spectrum: { embed: spreadSpectrumEmbed, extract: spreadSpectrumExtract },
  audio_lsb: { embed: audioLSBEmbed, extract: audioLSBExtract }
};

/**
 * Detect media format from file data or MIME type
 * @param {ArrayBuffer|File|Blob} input - Media data
 * @param {string} mimeType - Optional MIME type override
 * @returns {Object} Format information
 */
export function detectMediaFormat(input, mimeType = null) {
  // Try to get MIME type from File/Blob
  if (!mimeType && (input instanceof File || input instanceof Blob)) {
    mimeType = input.type;
  }
  
  // If we have a MIME type, use it
  if (mimeType && SUPPORTED_FORMATS[mimeType]) {
    return {
      mimeType,
      ...SUPPORTED_FORMATS[mimeType]
    };
  }
  
  // Try to detect from file signature
  const data = input instanceof ArrayBuffer ? input : 
               input instanceof File || input instanceof Blob ? null : input.buffer;
  
  if (data) {
    const signature = new Uint8Array(data, 0, Math.min(12, data.byteLength));
    
    // JPEG signature: FF D8 FF
    if (signature[0] === 0xFF && signature[1] === 0xD8 && signature[2] === 0xFF) {
      return { mimeType: 'image/jpeg', ...SUPPORTED_FORMATS['image/jpeg'] };
    }
    
    // PNG signature: 89 50 4E 47 0D 0A 1A 0A
    if (signature[0] === 0x89 && signature[1] === 0x50 && 
        signature[2] === 0x4E && signature[3] === 0x47) {
      return { mimeType: 'image/png', ...SUPPORTED_FORMATS['image/png'] };
    }
    
    // WAV signature: 52 49 46 46 ... 57 41 56 45
    if (signature[0] === 0x52 && signature[1] === 0x49 && 
        signature[2] === 0x46 && signature[3] === 0x46 &&
        signature[8] === 0x57 && signature[9] === 0x41) {
      return { mimeType: 'audio/wav', ...SUPPORTED_FORMATS['audio/wav'] };
    }
    
    // WebP signature: 52 49 46 46 ... 57 45 42 50
    if (signature[0] === 0x52 && signature[1] === 0x49 && 
        signature[2] === 0x46 && signature[3] === 0x46 &&
        signature[8] === 0x57 && signature[9] === 0x45) {
      return { mimeType: 'image/webp', ...SUPPORTED_FORMATS['image/webp'] };
    }
  }
  
  throw new Error('Unsupported or unrecognized media format');
}

/**
 * Load media file and prepare for steganography
 * @param {File|Blob|ArrayBuffer} mediaFile - Media file to load
 * @param {string} mimeType - Optional MIME type
 * @returns {Promise<Object>} Media object with data and metadata
 */
export async function loadMediaFile(mediaFile, mimeType = null) {
  try {
    const format = detectMediaFormat(mediaFile, mimeType);
    
    let arrayBuffer;
    if (mediaFile instanceof ArrayBuffer) {
      arrayBuffer = mediaFile;
    } else {
      arrayBuffer = await mediaFile.arrayBuffer();
    }
    
    const mediaObject = {
      format,
      data: arrayBuffer,
      size: arrayBuffer.byteLength,
      originalFile: mediaFile instanceof File ? mediaFile : null
    };
    
    // Type-specific processing with better error handling
    if (format.type === 'image') {
      try {
        const blob = new Blob([arrayBuffer], { type: format.mimeType });
        const image = await loadImage(blob);
        
        // Validate image dimensions
        if (!image.width || !image.height) {
          throw new Error('Invalid image dimensions');
        }
        
        if (image.width > 4000 || image.height > 4000) {
          throw new Error('Image too large (max 4000x4000 pixels)');
        }
        
        const canvasData = imageToCanvas(image);
        
        if (!canvasData || !canvasData.imageData) {
          throw new Error('Failed to process image canvas data');
        }
        
        mediaObject.image = image;
        mediaObject.canvas = canvasData.canvas;
        mediaObject.imageData = canvasData.imageData;
        mediaObject.dimensions = {
          width: canvasData.width,
          height: canvasData.height
        };
        
        // Generate thumbnail with error handling
        try {
          mediaObject.thumbnail = await generateThumbnail(image, 200);
        } catch (thumbError) {
          console.warn('Thumbnail generation failed:', thumbError);
          // Create a simple placeholder thumbnail URL
          const canvas = document.createElement('canvas');
          canvas.width = 200;
          canvas.height = 200;
          const ctx = canvas.getContext('2d');
          ctx.fillStyle = '#f0f0f0';
          ctx.fillRect(0, 0, 200, 200);
          ctx.fillStyle = '#999';
          ctx.font = '16px Arial';
          ctx.textAlign = 'center';
          ctx.fillText('Preview', 100, 100);
          mediaObject.thumbnail = canvas.toDataURL();
        }
        
        // Analyze for steganography with error handling
        try {
          mediaObject.analysis = analyzeImageForSteganography(canvasData.imageData);
        } catch (analysisError) {
          console.warn('Image analysis failed:', analysisError);
          mediaObject.analysis = {
            entropy: 'Unknown',
            suitability: { overall: 'Good' },
            dimensions: { totalPixels: image.width * image.height }
          };
        }
        
      } catch (imageError) {
        console.error('Image processing error:', imageError);
        throw new Error(`Failed to process image: ${imageError.message}`);
      }
      
    } else if (format.type === 'audio') {
      try {
        // Analyze audio capacity with error handling
        mediaObject.analysis = analyzeAudioCapacity(arrayBuffer);
      } catch (audioError) {
        console.warn('Audio analysis failed:', audioError);
        mediaObject.analysis = {
          capacity: { maxBytes: 1000 },
          recommendations: { qualityImpact: 'Unknown' }
        };
      }
    }
    
    return mediaObject;
    
  } catch (error) {
    console.error('Media loading error:', error);
    if (error.message.includes('stack') || error.name === 'RangeError') {
      throw new Error('File too large or complex to process. Please try a smaller file.');
    }
    throw new Error(`Failed to load media file: ${error.message}`);
  }
}

/**
 * Embed message into media file
 * @param {Object} mediaObject - Media object from loadMediaFile
 * @param {string} message - Message to embed
 * @param {Object} options - Embedding options
 * @returns {Promise<Object>} Result with modified media data
 */
export async function embedMessage(mediaObject, message, options = {}) {
  const { 
    technique = mediaObject.format.preferredTechnique,
    outputFormat = mediaObject.format.mimeType,
    quality = 0.92,
    ...techniqueOptions 
  } = options;
  
  // Validate technique
  if (!mediaObject.format.techniques.includes(technique)) {
    throw new Error(`Technique '${technique}' not supported for ${mediaObject.format.name} format`);
  }
  
  const techniqueImpl = TECHNIQUE_MAP[technique];
  if (!techniqueImpl) {
    throw new Error(`Technique '${technique}' not implemented`);
  }
  
  let modifiedData;
  let comparison = null;
  
  if (mediaObject.format.type === 'image') {
    // Image steganography
    const modifiedImageData = new ImageData(
      techniqueImpl.embed(mediaObject.imageData, message, techniqueOptions),
      mediaObject.imageData.width,
      mediaObject.imageData.height
    );
    
    // Generate comparison analysis
    comparison = createComparison(mediaObject.imageData, modifiedImageData);
    
    // Convert back to blob
    modifiedData = await imageDataToBlob(modifiedImageData, outputFormat, quality);
    
    // Generate preview
    const previewThumbnail = await generateThumbnail(modifiedImageData, 200);
    
    return {
      success: true,
      modifiedData,
      comparison,
      preview: {
        original: mediaObject.thumbnail,
        modified: previewThumbnail
      },
      metadata: {
        technique,
        messageLength: message.length,
        outputFormat,
        quality: comparison.quality
      }
    };
    
  } else if (mediaObject.format.type === 'audio') {
    // Audio steganography
    modifiedData = techniqueImpl.embed(mediaObject.data, message, techniqueOptions);
    
    return {
      success: true,
      modifiedData: new Blob([modifiedData], { type: outputFormat }),
      metadata: {
        technique,
        messageLength: message.length,
        outputFormat,
        originalSize: mediaObject.size,
        modifiedSize: modifiedData.byteLength
      }
    };
  }
  
  throw new Error(`Embedding not implemented for ${mediaObject.format.type} media`);
}

/**
 * Extract message from media file
 * @param {Object} mediaObject - Media object with steganographic data
 * @param {Object} originalMediaObject - Original media object for comparison (if needed)
 * @param {Object} options - Extraction options
 * @returns {Promise<Object>} Extraction result
 */
export async function extractMessage(mediaObject, originalMediaObject = null, options = {}) {
  const { 
    technique = mediaObject.format.preferredTechnique,
    ...techniqueOptions 
  } = options;
  
  const techniqueImpl = TECHNIQUE_MAP[technique];
  if (!techniqueImpl) {
    throw new Error(`Technique '${technique}' not implemented`);
  }
  
  if (mediaObject.format.type === 'image') {
    // Image steganography extraction
    const message = techniqueImpl.extract(mediaObject.imageData, techniqueOptions);
    
    return {
      success: true,
      message,
      metadata: {
        technique,
        messageLength: message.length,
        extractionSource: mediaObject.format.name
      }
    };
    
  } else if (mediaObject.format.type === 'audio') {
    // Audio steganography extraction
    let extractionData = mediaObject.data;
    
    // Some techniques need original for comparison
    if (technique === 'spread_spectrum' && originalMediaObject) {
      const message = techniqueImpl.extract(extractionData, originalMediaObject.data, techniqueOptions);
      return {
        success: true,
        message,
        metadata: { technique, messageLength: message.length }
      };
    } else {
      const message = techniqueImpl.extract(extractionData, techniqueOptions);
      return {
        success: true,
        message,
        metadata: { technique, messageLength: message.length }
      };
    }
  }
  
  throw new Error(`Extraction not implemented for ${mediaObject.format.type} media`);
}

/**
 * Analyze media capacity for steganography
 * @param {Object} mediaObject - Media object
 * @param {string} technique - Technique to analyze
 * @returns {Object} Capacity analysis
 */
export function analyzeCapacity(mediaObject, technique = null) {
  const targetTechnique = technique || mediaObject.format.preferredTechnique;
  
  if (mediaObject.format.type === 'image') {
    const { width, height } = mediaObject.dimensions;
    
    switch (targetTechnique) {
      case 'lsb':
        return {
          technique: targetTechnique,
          maxBytes: Math.floor(width * height * 3 / 8) - 4,
          capacity: 'High',
          quality: 'Minimal impact'
        };
        
      case 'lsb_enhanced':
        return {
          technique: targetTechnique,
          maxBytes: Math.floor(width * height * 3 * 0.25 / 8) - 8,
          capacity: 'Medium-High',
          quality: 'Low impact',
          features: ['Encryption', 'Magic Matrix', 'Adaptive embedding']
        };
        
      case 'dct':
        const blocks = Math.floor(width / 8) * Math.floor(height / 8);
        return {
          technique: targetTechnique,
          maxBytes: Math.floor(blocks * 40 / 8) - 4, // ~40 coefficients per block
          capacity: 'Medium',
          quality: 'JPEG-compatible',
          features: ['Compression resistant']
        };
        
      case 'dwt':
        const coefficients = width * height * 0.15; // ~15% of coefficients
        return {
          technique: targetTechnique,
          maxBytes: Math.floor(coefficients / 8) - 4,
          capacity: 'Medium',
          quality: 'High robustness',
          features: ['Excellent against attacks']
        };
        
      case 'adaptive':
        return {
          technique: targetTechnique,
          maxBytes: Math.floor(width * height * 0.2 / 8) - 7, // ~20% adaptive capacity
          capacity: 'Medium',
          quality: 'Natural embedding',
          features: ['Edge detection', 'Texture analysis', 'Redundancy']
        };
        
      case 'spread_spectrum':
        const locations = (width - 2) * (height - 2) * 3;
        const dataChips = locations - (56 * 31); // Header overhead
        return {
          technique: targetTechnique,
          maxBytes: Math.floor(dataChips / (31 * 8)) - 1, // 31-chip spreading
          capacity: 'Low-Medium',
          quality: 'Excellent resistance',
          features: ['Noise resistant', 'Error correction', 'Very secure']
        };
    }
  } else if (mediaObject.format.type === 'audio' && mediaObject.analysis) {
    return {
      technique: 'audio_lsb',
      ...mediaObject.analysis.capacity,
      quality: mediaObject.analysis.recommendations.qualityImpact,
      features: ['Multi-channel support', 'Configurable LSB depth']
    };
  }
  
  return { error: 'Capacity analysis not available' };
}

/**
 * Get recommended settings for steganography
 * @param {Object} mediaObject - Media object
 * @param {number} messageSize - Size of message to embed
 * @returns {Object} Recommended settings
 */
export function getRecommendedSettings(mediaObject, messageSize) {
  const recommendations = {
    techniques: [],
    settings: {},
    warnings: []
  };
  
  // Analyze each available technique
  for (const technique of mediaObject.format.techniques) {
    const capacity = analyzeCapacity(mediaObject, technique);
    
    if (capacity.maxBytes >= messageSize) {
      recommendations.techniques.push({
        technique,
        capacity: capacity.maxBytes,
        suitability: capacity.maxBytes > messageSize * 2 ? 'Excellent' : 
                    capacity.maxBytes > messageSize * 1.5 ? 'Good' : 'Adequate',
        features: capacity.features || []
      });
    }
  }
  
  // Sort by suitability and capacity
  recommendations.techniques.sort((a, b) => {
    const suitabilityOrder = { 'Excellent': 3, 'Good': 2, 'Adequate': 1 };
    return (suitabilityOrder[b.suitability] || 0) - (suitabilityOrder[a.suitability] || 0) ||
           b.capacity - a.capacity;
  });
  
  // Set recommended technique
  if (recommendations.techniques.length > 0) {
    const best = recommendations.techniques[0];
    recommendations.recommended = best.technique;
    
    // Technique-specific settings
    switch (best.technique) {
      case 'lsb_enhanced':
        recommendations.settings = {
          password: 'user_defined',
          useAdaptiveEmbedding: true,
          useMagicMatrix: true,
          encryptMessage: true
        };
        break;
        
      case 'adaptive':
        recommendations.settings = {
          useRedundancy: messageSize < best.capacity / 2,
          password: 'user_defined'
        };
        break;
        
      case 'spread_spectrum':
        recommendations.settings = {
          spreadingFactor: 31,
          useErrorCorrection: true,
          password: 'user_defined'
        };
        break;
    }
  } else {
    recommendations.warnings.push('Message too large for any available technique');
  }
  
  // Add format-specific warnings
  if (mediaObject.format.lossy && recommendations.recommended !== 'dct') {
    recommendations.warnings.push('Lossy format may affect steganographic data quality');
  }
  
  if (mediaObject.format.limitations) {
    recommendations.warnings.push(mediaObject.format.limitations);
  }
  
  return recommendations;
}

/**
 * Generate download blob with appropriate filename
 * @param {Blob|ArrayBuffer} data - File data
 * @param {string} originalName - Original filename
 * @param {string} operation - Operation performed ('embed' or 'extract')
 * @param {string} format - Output format
 * @returns {Object} Download information
 */
export function prepareDownload(data, originalName = 'file', operation = 'embed', format = null) {
  const blob = data instanceof Blob ? data : new Blob([data]);
  const url = URL.createObjectURL(blob);
  
  // Generate filename
  const baseName = originalName.replace(/\.[^/.]+$/, ''); // Remove extension
  const extension = format ? format.split('/')[1] : 
                   originalName.includes('.') ? originalName.split('.').pop() : 'bin';
  
  const suffix = operation === 'embed' ? '_stego' : '_extracted';
  const filename = `${baseName}${suffix}.${extension}`;
  
  return {
    blob,
    url,
    filename,
    size: blob.size,
    type: blob.type || 'application/octet-stream'
  };
}