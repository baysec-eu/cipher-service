// Compression Operations - Gzip, Deflate, ZIP, Bzip2
// Uses CompressionStream API with pako fallback for broad browser support

import pako from 'pako';

// Helper to use CompressionStream if available, otherwise pako
async function compressWithStream(data, format) {
  const inputData = typeof data === 'string' ? new TextEncoder().encode(data) : data;

  if (typeof CompressionStream !== 'undefined') {
    try {
      const cs = new CompressionStream(format);
      const writer = cs.writable.getWriter();
      const reader = cs.readable.getReader();

      writer.write(inputData);
      writer.close().catch(() => {});

      const chunks = [];
      let done = false;
      while (!done) {
        const { value, done: readerDone } = await reader.read();
        done = readerDone;
        if (value) chunks.push(value);
      }

      const totalLength = chunks.reduce((sum, chunk) => sum + chunk.length, 0);
      const result = new Uint8Array(totalLength);
      let offset = 0;
      for (const chunk of chunks) {
        result.set(chunk, offset);
        offset += chunk.length;
      }
      return result;
    } catch {
      // Fall through to pako
    }
  }

  // Pako fallback
  if (format === 'gzip') {
    return pako.gzip(inputData);
  } else {
    return pako.deflate(inputData);
  }
}

async function decompressWithStream(compressedData, format) {
  if (typeof DecompressionStream !== 'undefined') {
    try {
      const ds = new DecompressionStream(format);
      const writer = ds.writable.getWriter();
      const reader = ds.readable.getReader();

      // Write/close promises reject on corrupt data; catch them so the failure
      // surfaces through reader.read() instead of as an unhandled rejection.
      writer.write(compressedData).catch(() => {});
      writer.close().catch(() => {});

      const chunks = [];
      let done = false;
      while (!done) {
        const { value, done: readerDone } = await reader.read();
        done = readerDone;
        if (value) chunks.push(value);
      }

      const totalLength = chunks.reduce((sum, chunk) => sum + chunk.length, 0);
      const result = new Uint8Array(totalLength);
      let offset = 0;
      for (const chunk of chunks) {
        result.set(chunk, offset);
        offset += chunk.length;
      }
      return result;
    } catch {
      // Fall through to pako
    }
  }

  // Pako fallback. pako throws plain strings (e.g. "incorrect header check"),
  // so wrap them in a real Error with that reason.
  try {
    if (format === 'gzip') {
      return pako.ungzip(compressedData);
    }
    return pako.inflate(compressedData);
  } catch (e) {
    throw new Error(describeInflateError(e));
  }
}

function describeInflateError(e) {
  const msg = (e && e.message) || (typeof e === 'string' ? e : '') || String(e || '');
  return msg && msg !== 'undefined' ? msg : 'corrupt or truncated compressed data';
}

// === GZIP OPERATIONS ===

export async function gzipCompress(data) {
  try {
    const result = await compressWithStream(data, 'gzip');
    return Array.from(result).map(b => b.toString(16).padStart(2, '0')).join('');
  } catch (error) {
    throw new Error(`Gzip compression failed: ${error.message}`);
  }
}

// Compressed input may arrive as hex (the format the compress operations emit) or as Base64
// (how payloads usually appear in scripts and logs). Hex wins when the text is valid as both.
function compressedInputToBytes(input) {
  const text = String(input == null ? '' : input).replace(/\s+/g, '');
  if (!text) throw new Error('empty input');
  if (/^[0-9a-fA-F]+$/.test(text) && text.length % 2 === 0) {
    return new Uint8Array(text.match(/.{2}/g).map(byte => parseInt(byte, 16)));
  }
  const b64 = text.replace(/-/g, '+').replace(/_/g, '/');
  if (/^[A-Za-z0-9+/]+={0,2}$/.test(b64)) {
    const bin = atob(b64);
    const bytes = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
    return bytes;
  }
  throw new Error('input must be hex or Base64 encoded compressed data');
}

export async function gzipDecompress(hexData) {
  try {
    const compressedData = compressedInputToBytes(hexData);
    if (compressedData.length < 18 || compressedData[0] !== 0x1f || compressedData[1] !== 0x8b) {
      const head = Array.from(compressedData.slice(0, 2), b => b.toString(16).padStart(2, '0')).join(' ');
      throw new Error(compressedData.length < 18
        ? `input is ${compressedData.length} bytes, too short for a gzip member (minimum 18)`
        : `not gzip data: expected magic bytes 1f 8b, got ${head}`);
    }
    const result = await decompressWithStream(compressedData, 'gzip');
    return new TextDecoder().decode(result);
  } catch (error) {
    throw new Error(`Gzip decompression failed: ${describeInflateError(error)}`);
  }
}

// === DEFLATE OPERATIONS ===

export async function deflateCompress(data) {
  try {
    const result = await compressWithStream(data, 'deflate');
    return Array.from(result).map(b => b.toString(16).padStart(2, '0')).join('');
  } catch (error) {
    throw new Error(`Deflate compression failed: ${error.message}`);
  }
}

export async function deflateDecompress(hexData) {
  try {
    const compressedData = compressedInputToBytes(hexData);
    const result = await decompressWithStream(compressedData, 'deflate');
    return new TextDecoder().decode(result);
  } catch (error) {
    throw new Error(`Deflate decompression failed: ${describeInflateError(error)}`);
  }
}

// === ZIP OPERATIONS (Simplified) ===

export function createZipFile(files) {
  try {
    // Simple ZIP file creation (minimal implementation)
    let zipData = [];
    let centralDirectory = [];
    let offset = 0;
    
    for (const [filename, content] of Object.entries(files)) {
      const fileData = typeof content === 'string' ? new TextEncoder().encode(content) : content;
      
      // Local file header
      const header = new Uint8Array(30 + filename.length);
      const view = new DataView(header.buffer);
      
      view.setUint32(0, 0x04034b50, true); // Local file header signature
      view.setUint16(4, 20, true); // Version needed to extract
      view.setUint16(6, 0, true); // General purpose bit flag
      view.setUint16(8, 0, true); // Compression method (stored)
      view.setUint16(10, 0, true); // Last mod file time
      view.setUint16(12, 0, true); // Last mod file date
      view.setUint32(14, crc32(fileData), true); // CRC-32
      view.setUint32(18, fileData.length, true); // Compressed size
      view.setUint32(22, fileData.length, true); // Uncompressed size
      view.setUint16(26, filename.length, true); // File name length
      view.setUint16(28, 0, true); // Extra field length
      
      // Copy filename
      const filenameBytes = new TextEncoder().encode(filename);
      header.set(filenameBytes, 30);
      
      zipData.push(header);
      zipData.push(fileData);
      
      // Central directory record
      const cdRecord = new Uint8Array(46 + filename.length);
      const cdView = new DataView(cdRecord.buffer);
      
      cdView.setUint32(0, 0x02014b50, true); // Central directory header signature
      cdView.setUint16(4, 20, true); // Version made by
      cdView.setUint16(6, 20, true); // Version needed to extract
      cdView.setUint16(8, 0, true); // General purpose bit flag
      cdView.setUint16(10, 0, true); // Compression method
      cdView.setUint16(12, 0, true); // Last mod file time
      cdView.setUint16(14, 0, true); // Last mod file date
      cdView.setUint32(16, crc32(fileData), true); // CRC-32
      cdView.setUint32(20, fileData.length, true); // Compressed size
      cdView.setUint32(24, fileData.length, true); // Uncompressed size
      cdView.setUint16(28, filename.length, true); // File name length
      cdView.setUint16(30, 0, true); // Extra field length
      cdView.setUint16(32, 0, true); // File comment length
      cdView.setUint16(34, 0, true); // Disk number start
      cdView.setUint16(36, 0, true); // Internal file attributes
      cdView.setUint32(38, 0, true); // External file attributes
      cdView.setUint32(42, offset, true); // Relative offset of local header
      
      cdRecord.set(filenameBytes, 46);
      centralDirectory.push(cdRecord);
      
      offset += header.length + fileData.length;
    }
    
    // End of central directory record
    const cdSize = centralDirectory.reduce((sum, record) => sum + record.length, 0);
    const eocd = new Uint8Array(22);
    const eocdView = new DataView(eocd.buffer);
    
    eocdView.setUint32(0, 0x06054b50, true); // End of central dir signature
    eocdView.setUint16(4, 0, true); // Number of this disk
    eocdView.setUint16(6, 0, true); // Number of disk with start of central directory
    eocdView.setUint16(8, Object.keys(files).length, true); // Total number of entries on this disk
    eocdView.setUint16(10, Object.keys(files).length, true); // Total number of entries
    eocdView.setUint32(12, cdSize, true); // Size of central directory
    eocdView.setUint32(16, offset, true); // Offset of start of central directory
    eocdView.setUint16(20, 0, true); // Comment length
    
    // Combine all parts
    const totalSize = zipData.reduce((sum, chunk) => sum + chunk.length, 0) + cdSize + eocd.length;
    const result = new Uint8Array(totalSize);
    let resultOffset = 0;
    
    for (const chunk of zipData) {
      result.set(chunk, resultOffset);
      resultOffset += chunk.length;
    }
    
    for (const record of centralDirectory) {
      result.set(record, resultOffset);
      resultOffset += record.length;
    }
    
    result.set(eocd, resultOffset);
    
    return Array.from(result).map(b => b.toString(16).padStart(2, '0')).join('');
  } catch (error) {
    throw new Error(`ZIP creation failed: ${error.message}`);
  }
}

// Simple CRC32 implementation
function crc32(data) {
  const table = [];
  for (let i = 0; i < 256; i++) {
    let c = i;
    for (let j = 0; j < 8; j++) {
      c = (c & 1) ? (0xEDB88320 ^ (c >>> 1)) : (c >>> 1);
    }
    table[i] = c;
  }
  
  let crc = 0 ^ (-1);
  for (let i = 0; i < data.length; i++) {
    crc = (crc >>> 8) ^ table[(crc ^ data[i]) & 0xFF];
  }
  
  return (crc ^ (-1)) >>> 0;
}

// === LZ STRING COMPRESSION (JavaScript-compatible) ===

export function lzStringCompress(data) {
  try {
    // Operate on the UTF-8 byte stream (as a latin1 string) so the codec is
    // binary-safe for all input, including NUL bytes and multibyte characters.
    const bytes = new TextEncoder().encode(String(data));
    let input = '';
    for (let i = 0; i < bytes.length; i++) input += String.fromCharCode(bytes[i]);

    if (input.length === 0) return '';

    const dictionary = {};
    let dictSize = 256;
    let w = '';
    const result = [];

    for (let i = 0; i < 256; i++) {
      dictionary[String.fromCharCode(i)] = i;
    }

    for (let i = 0; i < input.length; i++) {
      const c = input.charAt(i);
      const wc = w + c;

      if (dictionary[wc] !== undefined) {
        w = wc;
      } else {
        result.push(dictionary[w]);
        dictionary[wc] = dictSize++;
        w = c;
      }
    }

    if (w !== '') {
      result.push(dictionary[w]);
    }

    return result.join(',');
  } catch (error) {
    throw new Error(`LZ String compression failed: ${error.message}`);
  }
}

export function lzStringDecompress(compressedData) {
  try {
    if (compressedData === '' || compressedData == null) return '';
    const input = String(compressedData).split(',').map(Number);

    const dictionary = {};
    let dictSize = 256;

    for (let i = 0; i < 256; i++) {
      dictionary[i] = String.fromCharCode(i);
    }

    let w = String.fromCharCode(input[0]);
    let out = w;

    for (let i = 1; i < input.length; i++) {
      const k = input[i];
      let entry;

      if (dictionary[k] !== undefined) {
        entry = dictionary[k];
      } else if (k === dictSize) {
        entry = w + w.charAt(0);
      } else {
        throw new Error('Invalid compressed data');
      }

      out += entry;
      dictionary[dictSize++] = w + entry.charAt(0);
      w = entry;
    }

    // Reinterpret the latin1 byte string as UTF-8.
    const bytes = new Uint8Array(out.length);
    for (let i = 0; i < out.length; i++) bytes[i] = out.charCodeAt(i) & 0xff;
    return new TextDecoder().decode(bytes);
  } catch (error) {
    throw new Error(`LZ String decompression failed: ${error.message}`);
  }
}

// === BASE64 COMPRESSION UTILITIES ===

export function compressToBase64(data) {
  try {
    const compressed = lzStringCompress(data);
    return btoa(compressed);
  } catch (error) {
    throw new Error(`Compression to Base64 failed: ${error.message}`);
  }
}

export function decompressFromBase64(base64Data) {
  try {
    const compressed = atob(base64Data);
    return lzStringDecompress(compressed);
  } catch (error) {
    throw new Error(`Decompression from Base64 failed: ${error.message}`);
  }
}

// === RLE COMPRESSION (Run-Length Encoding) ===

// Run-length encoding over the UTF-8 byte stream. Each run is emitted as
// "<count>x<2-hex-byte>", which is unambiguous and binary-safe (reversible for
// any input, including digits, NUL bytes and multibyte/emoji characters).
export function rleCompress(data) {
  try {
    const bytes = new TextEncoder().encode(String(data));
    if (bytes.length === 0) return '';

    let result = '';
    let count = 1;
    let current = bytes[0];

    const flush = () => {
      result += `${count}x${current.toString(16).padStart(2, '0')}`;
    };

    for (let i = 1; i < bytes.length; i++) {
      if (bytes[i] === current && count < 0xffffffff) {
        count++;
      } else {
        flush();
        current = bytes[i];
        count = 1;
      }
    }
    flush();

    return result;
  } catch (error) {
    throw new Error(`RLE compression failed: ${error.message}`);
  }
}

export function rleDecompress(compressedData) {
  try {
    const input = String(compressedData);
    if (input === '') return '';

    const bytes = [];
    const re = /(\d+)x([0-9A-Fa-f]{2})/g;
    let match;
    while ((match = re.exec(input)) !== null) {
      const count = parseInt(match[1], 10);
      const byte = parseInt(match[2], 16);
      for (let i = 0; i < count; i++) bytes.push(byte);
    }

    return new TextDecoder().decode(new Uint8Array(bytes));
  } catch (error) {
    throw new Error(`RLE decompression failed: ${error.message}`);
  }
}

// === COMPRESSION ANALYSIS ===

export function compressionAnalysis(originalData, compressedData) {
  const originalSize = typeof originalData === 'string' 
    ? new TextEncoder().encode(originalData).length 
    : originalData.length;
    
  const compressedSize = typeof compressedData === 'string'
    ? new TextEncoder().encode(compressedData).length
    : compressedData.length;
    
  const ratio = originalSize > 0 ? (compressedSize / originalSize * 100).toFixed(2) : 0;
  const savings = originalSize - compressedSize;
  const savingsPercent = originalSize > 0 ? ((savings / originalSize) * 100).toFixed(2) : 0;
  
  return `Compression Analysis:
Original size: ${originalSize} bytes
Compressed size: ${compressedSize} bytes  
Compression ratio: ${ratio}%
Space saved: ${savings} bytes (${savingsPercent}%)
${savings > 0 ? 'Compression effective' : 'Compression ineffective'}`;
}

// Export all compression operations
export const compression = {
  gzip: {
    compress: gzipCompress,
    decompress: gzipDecompress
  },
  deflate: {
    compress: deflateCompress,
    decompress: deflateDecompress
  },
  zip: {
    create: createZipFile
  },
  lzString: {
    compress: lzStringCompress,
    decompress: lzStringDecompress
  },
  base64: {
    compress: compressToBase64,
    decompress: decompressFromBase64
  },
  rle: {
    compress: rleCompress,
    decompress: rleDecompress
  },
  utils: {
    analysis: compressionAnalysis
  }
};