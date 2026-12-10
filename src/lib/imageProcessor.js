/**
 * Image Processing and Format Support for Steganography
 * Handles various image formats with preview functionality
 * Supports JPEG, PNG, WebP, BMP and other common formats
 */

/**
 * Supported image formats and their properties
 */
export const SUPPORTED_FORMATS = {
  'image/jpeg': {
    extensions: ['.jpg', '.jpeg'],
    name: 'JPEG',
    supportsTransparency: false,
    preferredTechnique: 'dct',
    quality: 'lossy'
  },
  'image/png': {
    extensions: ['.png'],
    name: 'PNG',
    supportsTransparency: true,
    preferredTechnique: 'lsb_enhanced',
    quality: 'lossless'
  },
  'image/webp': {
    extensions: ['.webp'],
    name: 'WebP',
    supportsTransparency: true,
    preferredTechnique: 'adaptive',
    quality: 'both'
  },
  'image/bmp': {
    extensions: ['.bmp'],
    name: 'BMP',
    supportsTransparency: false,
    preferredTechnique: 'lsb',
    quality: 'lossless'
  },
  'image/gif': {
    extensions: ['.gif'],
    name: 'GIF',
    supportsTransparency: true,
    preferredTechnique: 'lsb',
    quality: 'lossless',
    notes: 'Limited color palette may affect steganography'
  }
};

/**
 * Load image from various sources
 * @param {File|Blob|ArrayBuffer|string} source - Image source
 * @returns {Promise<HTMLImageElement>} Loaded image element
 */
export async function loadImage(source) {
  return new Promise((resolve, reject) => {
    const img = new Image();
    
    img.onload = () => resolve(img);
    img.onerror = () => reject(new Error('Failed to load image'));
    
    if (source instanceof File || source instanceof Blob) {
      img.src = URL.createObjectURL(source);
    } else if (source instanceof ArrayBuffer) {
      const blob = new Blob([source]);
      img.src = URL.createObjectURL(blob);
    } else if (typeof source === 'string') {
      img.src = source;
    } else {
      reject(new Error('Unsupported image source type'));
    }
  });
}

/**
 * Convert image to canvas and get image data
 * @param {HTMLImageElement} image - Image element
 * @returns {Object} Canvas context and image data
 */
export function imageToCanvas(image) {
  const canvas = document.createElement('canvas');
  const ctx = canvas.getContext('2d');
  
  canvas.width = image.naturalWidth || image.width;
  canvas.height = image.naturalHeight || image.height;
  
  ctx.drawImage(image, 0, 0);
  
  const imageData = ctx.getImageData(0, 0, canvas.width, canvas.height);
  
  return {
    canvas,
    context: ctx,
    imageData,
    width: canvas.width,
    height: canvas.height
  };
}

/**
 * Convert image data back to canvas and generate blob
 * @param {ImageData} imageData - Modified image data
 * @param {string} format - Output format (image/png, image/jpeg, etc.)
 * @param {number} quality - JPEG quality (0.0 - 1.0)
 * @returns {Promise<Blob>} Image blob
 */
export async function imageDataToBlob(imageData, format = 'image/png', quality = 0.92) {
  return new Promise((resolve, reject) => {
    const canvas = document.createElement('canvas');
    const ctx = canvas.getContext('2d');
    
    canvas.width = imageData.width;
    canvas.height = imageData.height;
    
    ctx.putImageData(imageData, 0, 0);
    
    canvas.toBlob((blob) => {
      if (blob) {
        resolve(blob);
      } else {
        reject(new Error('Failed to convert image data to blob'));
      }
    }, format, quality);
  });
}

/**
 * Generate thumbnail preview
 * @param {HTMLImageElement|ImageData} source - Image source
 * @param {number} maxSize - Maximum thumbnail size
 * @returns {Promise<string>} Data URL for thumbnail
 */
export async function generateThumbnail(source, maxSize = 200) {
  return new Promise((resolve, reject) => {
    const canvas = document.createElement('canvas');
    const ctx = canvas.getContext('2d');
    
    let sourceWidth, sourceHeight;
    
    if (source instanceof HTMLImageElement) {
      sourceWidth = source.naturalWidth || source.width;
      sourceHeight = source.naturalHeight || source.height;
    } else if (source.width && source.height) {
      sourceWidth = source.width;
      sourceHeight = source.height;
    } else {
      reject(new Error('Invalid source for thumbnail generation'));
      return;
    }
    
    // Calculate thumbnail dimensions maintaining aspect ratio
    const aspectRatio = sourceWidth / sourceHeight;
    let thumbnailWidth, thumbnailHeight;
    
    if (sourceWidth > sourceHeight) {
      thumbnailWidth = Math.min(maxSize, sourceWidth);
      thumbnailHeight = thumbnailWidth / aspectRatio;
    } else {
      thumbnailHeight = Math.min(maxSize, sourceHeight);
      thumbnailWidth = thumbnailHeight * aspectRatio;
    }
    
    canvas.width = thumbnailWidth;
    canvas.height = thumbnailHeight;
    
    if (source instanceof HTMLImageElement) {
      ctx.drawImage(source, 0, 0, thumbnailWidth, thumbnailHeight);
    } else {
      // Create temporary canvas for ImageData
      const tempCanvas = document.createElement('canvas');
      const tempCtx = tempCanvas.getContext('2d');
      tempCanvas.width = sourceWidth;
      tempCanvas.height = sourceHeight;
      tempCtx.putImageData(source, 0, 0);
      
      ctx.drawImage(tempCanvas, 0, 0, thumbnailWidth, thumbnailHeight);
    }
    
    const dataUrl = canvas.toDataURL('image/jpeg', 0.8);
    resolve(dataUrl);
  });
}

/**
 * Analyze image properties for steganography
 * @param {ImageData} imageData - Image data to analyze
 * @returns {Object} Analysis results
 */
export function analyzeImageForSteganography(imageData) {
  const pixels = imageData.data;
  const totalPixels = imageData.width * imageData.height;
  
  // Calculate color distribution
  const colorChannels = { r: [], g: [], b: [], a: [] };
  
  for (let i = 0; i < pixels.length; i += 4) {
    colorChannels.r.push(pixels[i]);
    colorChannels.g.push(pixels[i + 1]);
    colorChannels.b.push(pixels[i + 2]);
    colorChannels.a.push(pixels[i + 3]);
  }
  
  // Calculate statistics for each channel
  const channelStats = {};
  Object.keys(colorChannels).forEach(channel => {
    const values = colorChannels[channel];
    const mean = values.reduce((sum, val) => sum + val, 0) / values.length;
    const variance = values.reduce((sum, val) => sum + Math.pow(val - mean, 2), 0) / values.length;
    const stdDev = Math.sqrt(variance);
    
    channelStats[channel] = {
      mean: mean.toFixed(2),
      variance: variance.toFixed(2),
      stdDev: stdDev.toFixed(2),
      min: Math.min(...values),
      max: Math.max(...values)
    };
  });
  
  // Calculate histogram for green channel (commonly used for steganography)
  const histogram = new Array(256).fill(0);
  for (let i = 1; i < pixels.length; i += 4) { // Green channel
    histogram[pixels[i]]++;
  }
  
  // Calculate entropy
  const entropy = histogram.reduce((sum, count) => {
    if (count > 0) {
      const probability = count / totalPixels;
      return sum - probability * Math.log2(probability);
    }
    return sum;
  }, 0);
  
  // Estimate capacity for different techniques
  const capacityEstimates = {
    lsb: Math.floor(totalPixels * 3 / 8) - 4, // 3 channels, 1 bit per channel
    lsb_enhanced: Math.floor(totalPixels * 3 * 0.25 / 8) - 8, // 25% capacity
    dct: Math.floor(totalPixels * 0.1), // ~10% in DCT coefficients
    dwt: Math.floor(totalPixels * 0.15), // ~15% in wavelet coefficients
    adaptive: Math.floor(totalPixels * 0.2) // Depends on image complexity
  };
  
  // Assess image suitability
  const suitability = {
    overall: 'good',
    reasons: []
  };
  
  if (entropy < 6) {
    suitability.overall = 'fair';
    suitability.reasons.push('Low entropy may increase detectability');
  }
  
  if (channelStats.g.stdDev < 10) {
    suitability.overall = 'fair';
    suitability.reasons.push('Low variation in green channel');
  }
  
  if (totalPixels < 10000) {
    suitability.overall = 'limited';
    suitability.reasons.push('Small image size limits capacity');
  }
  
  return {
    dimensions: {
      width: imageData.width,
      height: imageData.height,
      totalPixels
    },
    channelStats,
    entropy: entropy.toFixed(3),
    capacityEstimates,
    suitability,
    recommendedTechniques: getRankedTechniques(imageData, entropy, channelStats)
  };
}

/**
 * Get ranked steganography techniques for an image
 * @param {ImageData} imageData - Image data
 * @param {number} entropy - Image entropy
 * @param {Object} channelStats - Channel statistics
 * @returns {Array} Ranked techniques
 */
function getRankedTechniques(imageData, entropy, channelStats) {
  const techniques = [
    {
      name: 'Enhanced LSB',
      id: 'lsb_enhanced',
      score: 0,
      reasons: []
    },
    {
      name: 'Adaptive',
      id: 'adaptive',
      score: 0,
      reasons: []
    },
    {
      name: 'Basic LSB',
      id: 'lsb',
      score: 0,
      reasons: []
    },
    {
      name: 'DCT-based',
      id: 'dct',
      score: 0,
      reasons: []
    },
    {
      name: 'DWT-based',
      id: 'dwt',
      score: 0,
      reasons: []
    }
  ];
  
  // Score based on image properties
  techniques.forEach(technique => {
    switch (technique.id) {
      case 'lsb_enhanced':
        technique.score += entropy > 6 ? 20 : 10;
        technique.score += channelStats.g.stdDev > 15 ? 15 : 5;
        technique.reasons.push('Good for high-entropy images');
        break;
        
      case 'adaptive':
        technique.score += entropy > 7 ? 25 : 15;
        technique.score += channelStats.g.variance > 200 ? 15 : 8;
        technique.reasons.push('Excellent for complex images');
        break;
        
      case 'lsb':
        technique.score += 10; // Always decent baseline
        technique.reasons.push('Simple and reliable');
        break;
        
      case 'dct':
        technique.score += imageData.width % 8 === 0 && imageData.height % 8 === 0 ? 15 : 5;
        technique.score += entropy > 6.5 ? 15 : 8;
        technique.reasons.push('Good for JPEG-compatible images');
        break;
        
      case 'dwt':
        const isPowerOfTwo = (imageData.width & (imageData.width - 1)) === 0 && 
                           (imageData.height & (imageData.height - 1)) === 0;
        technique.score += isPowerOfTwo ? 20 : 10;
        technique.score += entropy > 7 ? 15 : 10;
        technique.reasons.push('Excellent robustness');
        break;
    }
  });
  
  // Sort by score (descending)
  techniques.sort((a, b) => b.score - a.score);
  
  return techniques;
}

/**
 * Create before/after comparison
 * @param {ImageData} originalData - Original image data
 * @param {ImageData} modifiedData - Modified image data
 * @returns {Object} Comparison analysis
 */
export function createComparison(originalData, modifiedData) {
  if (originalData.width !== modifiedData.width || 
      originalData.height !== modifiedData.height) {
    throw new Error('Image dimensions must match for comparison');
  }
  
  const original = originalData.data;
  const modified = modifiedData.data;
  
  let totalDifference = 0;
  let maxDifference = 0;
  let changedPixels = 0;
  const channelDifferences = { r: 0, g: 0, b: 0, a: 0 };
  
  for (let i = 0; i < original.length; i += 4) {
    const channels = ['r', 'g', 'b', 'a'];
    let pixelChanged = false;
    
    for (let c = 0; c < 4; c++) {
      const diff = Math.abs(original[i + c] - modified[i + c]);
      channelDifferences[channels[c]] += diff;
      totalDifference += diff;
      maxDifference = Math.max(maxDifference, diff);
      
      if (diff > 0) pixelChanged = true;
    }
    
    if (pixelChanged) changedPixels++;
  }
  
  const totalPixels = originalData.width * originalData.height;
  const averageDifference = totalDifference / (original.length);
  
  // Calculate PSNR
  const mse = totalDifference / (original.length * 3); // RGB channels only
  const psnr = mse > 0 ? 20 * Math.log10(255) - 10 * Math.log10(mse) : Infinity;
  
  return {
    metrics: {
      totalPixels,
      changedPixels,
      percentageChanged: ((changedPixels / totalPixels) * 100).toFixed(2),
      averageDifference: averageDifference.toFixed(3),
      maxDifference,
      psnr: psnr === Infinity ? 'Infinite (identical)' : psnr.toFixed(2) + ' dB'
    },
    channelDifferences: {
      r: (channelDifferences.r / totalPixels).toFixed(3),
      g: (channelDifferences.g / totalPixels).toFixed(3),
      b: (channelDifferences.b / totalPixels).toFixed(3),
      a: (channelDifferences.a / totalPixels).toFixed(3)
    },
    quality: {
      rating: psnr > 50 ? 'Excellent' : 
              psnr > 40 ? 'Very Good' : 
              psnr > 30 ? 'Good' : 
              psnr > 20 ? 'Fair' : 'Poor',
      imperceptible: averageDifference < 1 && maxDifference < 5,
      steganographyDetectable: changedPixels / totalPixels > 0.1 // >10% pixels changed
    }
  };
}

/**
 * Get recommended format and settings for steganography
 * @param {string} originalFormat - Original image format
 * @param {string} technique - Steganography technique to use
 * @returns {Object} Format recommendations
 */
export function getFormatRecommendation(originalFormat, technique) {
  const formatInfo = SUPPORTED_FORMATS[originalFormat];
  
  if (!formatInfo) {
    return {
      format: 'image/png',
      quality: 1.0,
      reason: 'Unsupported original format, using PNG for safety'
    };
  }
  
  // DCT-based techniques work well with JPEG
  if (technique === 'dct' && originalFormat === 'image/jpeg') {
    return {
      format: 'image/jpeg',
      quality: 0.95,
      reason: 'DCT technique optimized for JPEG format'
    };
  }
  
  // For lossless techniques, prefer PNG
  if (['lsb', 'lsb_enhanced', 'adaptive'].includes(technique)) {
    return {
      format: 'image/png',
      quality: 1.0,
      reason: 'Lossless format preserves steganographic data'
    };
  }
  
  // Default to PNG for safety
  return {
    format: 'image/png',
    quality: 1.0,
    reason: 'PNG provides best compatibility and quality preservation'
  };
}