export function generateString(input, length = 10, charset = 'alphanumeric', customCharset = '', seed = '', format = 'plain') {
  
  if (length <= 0) {
    throw new Error('Length must be positive');
  }
  
  if (length > 100000) {
    throw new Error('Length too large (max 100000)');
  }
  
  try {
    // Handle Metasploit pattern generation
    if (charset === 'metasploit' || charset === 'pattern') {
      return generateMetasploitPattern(length);
    }
    
    let chars = '';
    
    // Define character sets
    const charsets = {
      lowercase: 'abcdefghijklmnopqrstuvwxyz',
      uppercase: 'ABCDEFGHIJKLMNOPQRSTUVWXYZ',
      letters: 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ',
      digits: '0123456789',
      alphanumeric: 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789',
      symbols: '!@#$%^&*()_+-=[]{}|;:,.<>?',
      ascii_printable: 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789!@#$%^&*()_+-=[]{}|;:,.<>?`~',
      hex: '0123456789abcdef',
      hex_upper: '0123456789ABCDEF',
      binary: '01',
      octal: '01234567',
      base64: 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/',
      base64url: 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_',
      safe_filename: 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_',
      uuid: '0123456789abcdef-',
      custom: customCharset
    };
    
    chars = charsets[charset] || charsets.alphanumeric;
    
    if (!chars) {
      throw new Error(`Invalid charset: ${charset}`);
    }
    
    // Initialize random number generator
    let random;
    if (seed !== null) {
      // Simple seeded random (not cryptographically secure)
      let seedValue = typeof seed === 'string' ? hashString(seed) : seed;
      random = () => {
        seedValue = (seedValue * 9301 + 49297) % 233280;
        return seedValue / 233280;
      };
    } else {
      // Use crypto.getRandomValues for better randomness
      const array = new Uint32Array(1);
      random = () => {
        crypto.getRandomValues(array);
        return array[0] / (0xffffffff + 1);
      };
    }
    
    // Generate string
    let result = '';
    for (let i = 0; i < length; i++) {
      const randomIndex = Math.floor(random() * chars.length);
      result += chars[randomIndex];
    }
    
    // Apply formatting
    switch (format) {
      case 'plain':
        return result;
      case 'quoted':
        return `"${result}"`;
      case 'hex':
        return Array.from(result)
          .map(c => c.charCodeAt(0).toString(16).padStart(2, '0'))
          .join('');
      case 'base64':
        return btoa(result);
      case 'uri':
        return encodeURIComponent(result);
      case 'json':
        return JSON.stringify(result);
      case 'c_string':
        return `"${result.replace(/\\/g, '\\\\').replace(/"/g, '\\"')}"`;
      case 'python_string':
        return `'${result.replace(/\\/g, '\\\\').replace(/'/g, "\\'")}'`;
      case 'array':
        return '[' + Array.from(result).map(c => `'${c}'`).join(', ') + ']';
      case 'bytes':
        return '[' + Array.from(result).map(c => c.charCodeAt(0)).join(', ') + ']';
      default:
        return result;
    }
  } catch (error) {
    throw new Error(`String generation error: ${error.message}`);
  }
};

// Simple string hash function for seeding
function hashString(str) {
  let hash = 0;
  for (let i = 0; i < str.length; i++) {
    const char = str.charCodeAt(i);
    hash = ((hash << 5) - hash) + char;
    hash = hash & hash; // Convert to 32-bit integer
  }
  return Math.abs(hash);
}

// Generate Metasploit-style pattern
// Creates a unique pattern where every 3-character substring is unique
// This is useful for buffer overflow exploitation to find exact offsets
function generateMetasploitPattern(length) {
  const upperCase = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ';
  const lowerCase = 'abcdefghijklmnopqrstuvwxyz';
  const numbers = '0123456789';
  
  let pattern = '';
  let patternLength = 0;
  
  // Generate pattern using the Metasploit algorithm
  for (let upper of upperCase) {
    for (let lower of lowerCase) {
      for (let num of numbers) {
        if (patternLength >= length) {
          return pattern.substring(0, length);
        }
        pattern += upper + lower + num;
        patternLength += 3;
      }
    }
  }
  
  return pattern.substring(0, length);
}

// Find offset in Metasploit pattern
export function findPatternOffset(pattern, searchString) {
  // The value to look up comes from the Search String field, or from the input
  // when that field is empty (e.g. the EIP/RIP value copied from a crash).
  let search = searchString == null ? '' : String(searchString).trim();
  if (!search) search = pattern == null ? '' : String(pattern).trim();
  if (!search) {
    throw new Error('Enter the value to look up (e.g. "Aa6A" or "0x41366141") in the input or the Search String field');
  }
  search = search.replace(/^0x/i, '');
  if (search.length < 3) {
    throw new Error(`Search string must be at least 3 characters; got "${search}"`);
  }
  searchString = search;
  
  // Generate enough pattern to search
  const fullPattern = generateMetasploitPattern(20280); // Max pattern length
  
  // Convert search string to different formats
  const searches = [
    searchString,
    searchString.split('').reverse().join(''), // Reversed (for little-endian)
  ];
  
  // If it looks like hex, also search for the ASCII representation
  if (/^[0-9a-fA-F]+$/.test(searchString) && searchString.length % 2 === 0) {
    try {
      const ascii = searchString.match(/.{2}/g)
        .map(hex => String.fromCharCode(parseInt(hex, 16)))
        .join('');
      searches.push(ascii);
      searches.push(ascii.split('').reverse().join(''));
    } catch (e) {
      // Ignore if not valid hex
    }
  }
  
  // Search for all variations
  const results = [];
  for (const search of searches) {
    const index = fullPattern.indexOf(search);
    if (index !== -1) {
      results.push({
        pattern: search,
        offset: index,
        hex: search.split('').map(c => c.charCodeAt(0).toString(16).padStart(2, '0')).join(''),
        reversed: search === searches[1] || search === searches[3]
      });
    }
  }
  
  if (results.length === 0) {
    throw new Error(`"${searchString}" was not found in the cyclic pattern (20280 bytes), also not reversed or hex-decoded`);
  }
  
  return results;
}

