/**
 * Simple conversion operations for numbers, hex, strings
 */

/**
 * Convert string to number
 * @param {string} input - String representation of number
 * @returns {string} - Number as string
 */
export function stringToNumber(input) {
  const num = parseFloat(String(input).trim());
  return isNaN(num) ? '0' : num.toString();
}

/**
 * Convert hex string to decimal number
 * @param {string} input - Hex string (with or without 0x prefix)
 * @returns {string} - Decimal number as string
 */
export function hexToNumber(input) {
  let hex = String(input).trim();
  
  // Remove 0x prefix if present
  if (hex.toLowerCase().startsWith('0x')) {
    hex = hex.slice(2);
  }
  
  // Validate hex
  if (!/^[0-9a-fA-F]+$/.test(hex)) {
    return '0';
  }
  
  const num = parseInt(hex, 16);
  return isNaN(num) ? '0' : num.toString();
}

/**
 * Convert decimal number to hex
 * @param {string} input - Decimal number
 * @param {boolean} uppercase - Use uppercase hex letters (default: false)
 * @returns {string} - Hex string
 */
export function numberToHex(input, uppercase = false) {
  const num = parseInt(String(input).trim());
  if (isNaN(num)) return '0';
  
  const hex = num.toString(16);
  return uppercase ? hex.toUpperCase() : hex;
}

// Empty -> default; an explicit base outside 2..36 (e.g. 0) is an error.
function baseParam(v, d) {
  if (v === undefined || v === null || String(v).trim() === '') return d;
  const n = parseInt(v, 10);
  if (Number.isNaN(n)) return d;
  if (n < 2 || n > 36) throw new Error(`Base must be between 2 and 36 (got ${n})`);
  return n;
}

/**
 * Convert number to different bases
 * @param {string} input - Decimal number
 * @param {number} base - Target base (2, 8, 16, etc.)
 * @returns {string} - Number in target base
 */
export function numberToBase(input, base = 2) {
  const num = parseInt(String(input).trim());
  const targetBase = baseParam(base, 2);
  
  if (isNaN(num)) {
    return '0';
  }
  
  return num.toString(targetBase);
}

/**
 * Convert from any base to decimal
 * @param {string} input - Number in source base
 * @param {number} fromBase - Source base (2, 8, 16, etc.)
 * @returns {string} - Decimal number
 */
export function baseToNumber(input, fromBase = 16) {
  const sourceBase = baseParam(fromBase, 16);
  
  const num = parseInt(String(input).trim(), sourceBase);
  return isNaN(num) ? '0' : num.toString();
}

/**
 * Parse and extract numbers from text
 * @param {string} input - Text containing numbers
 * @returns {string} - First number found
 */
export function extractNumber(input) {
  const match = String(input).match(/-?\d+\.?\d*/);
  return match ? match[0] : '0';
}

/**
 * Convert hex string to ASCII string
 * @param {string} input - Hex string
 * @returns {string} - ASCII string
 */
export function hexToAscii(input) {
  let hex = String(input).trim();
  
  // Remove 0x prefix if present
  if (hex.toLowerCase().startsWith('0x')) {
    hex = hex.slice(2);
  }
  
  // Ensure even length
  if (hex.length % 2 !== 0) {
    hex = '0' + hex;
  }
  
  let result = '';
  for (let i = 0; i < hex.length; i += 2) {
    const hexByte = hex.substr(i, 2);
    const decimal = parseInt(hexByte, 16);
    if (!isNaN(decimal)) {
      result += String.fromCharCode(decimal);
    }
  }
  
  return result;
}

/**
 * Convert ASCII string to hex
 * @param {string} input - ASCII string
 * @param {boolean} uppercase - Use uppercase hex (default: false)
 * @returns {string} - Hex string
 */
export function asciiToHex(input, uppercase = false) {
  let result = '';
  for (let i = 0; i < input.length; i++) {
    const hex = input.charCodeAt(i).toString(16).padStart(2, '0');
    result += uppercase ? hex.toUpperCase() : hex;
  }
  return result;
}

// === NUMBER BASE CONVERTERS (binary / decimal / hex) ===

function parseTokens(input) {
  return String(input).trim().split(/[\s,]+/).filter(Boolean);
}

// Validate every token up front: name the bad tokens instead of printing NaN.
function checkTokens(tokens, re, prefix, what) {
  const bad = [];
  tokens.forEach((t, i) => { if (!re.test(t.replace(prefix, ''))) bad.push(`#${i + 1} "${t}"`); });
  if (bad.length) throw new Error(`Not ${what}: ${bad.length} invalid token(s): ${bad.join(', ')}`);
}

/**
 * Binary to decimal. Tolerant of whitespace, commas and an optional 0b prefix.
 * Each whitespace/comma separated token is converted independently.
 */
export function binaryToDecimal(input) {
  const tokens = parseTokens(input);
  if (tokens.length === 0) return '';
  checkTokens(tokens, /^[01]+$/, /^0b/i, 'binary (0/1 digits, optional 0b)');
  return tokens.map(t => {
    const clean = t.replace(/^0b/i, '');
    if (!/^[01]+$/.test(clean)) return 'NaN';
    return BigInt('0b' + clean).toString(10);
  }).join(' ');
}

/**
 * Binary to hexadecimal. Lowercase by default; pass uppercase=true for A-F.
 */
export function binaryToHex(input, uppercase = false) {
  const tokens = parseTokens(input);
  if (tokens.length === 0) return '';
  checkTokens(tokens, /^[01]+$/, /^0b/i, 'binary (0/1 digits, optional 0b)');
  return tokens.map(t => {
    const clean = t.replace(/^0b/i, '');
    if (!/^[01]+$/.test(clean)) return 'NaN';
    const hex = BigInt('0b' + clean).toString(16);
    return uppercase ? hex.toUpperCase() : hex;
  }).join(' ');
}

/**
 * Hexadecimal to binary. Tolerant of whitespace, commas and an optional 0x prefix.
 */
export function hexToBinary(input) {
  const tokens = parseTokens(input);
  if (tokens.length === 0) return '';
  checkTokens(tokens, /^[0-9a-fA-F]+$/, /^0x/i, 'hex (0-9 a-f, optional 0x)');
  return tokens.map(t => {
    const clean = t.replace(/^0x/i, '');
    if (!/^[0-9a-fA-F]+$/.test(clean)) return 'NaN';
    return BigInt('0x' + clean).toString(2);
  }).join(' ');
}

// === NUMBER TO MULTI-ENCODING CODE POINT CONVERTER ===

function utf8BytesForCodePoint(cp) {
  if (cp < 0x80) return [cp];
  if (cp < 0x800) return [0xc0 | (cp >> 6), 0x80 | (cp & 0x3f)];
  if (cp < 0x10000) return [0xe0 | (cp >> 12), 0x80 | ((cp >> 6) & 0x3f), 0x80 | (cp & 0x3f)];
  return [
    0xf0 | (cp >> 18),
    0x80 | ((cp >> 12) & 0x3f),
    0x80 | ((cp >> 6) & 0x3f),
    0x80 | (cp & 0x3f)
  ];
}

function utf16UnitsForCodePoint(cp) {
  if (cp <= 0xffff) return [cp];
  const v = cp - 0x10000;
  return [0xd800 + (v >> 10), 0xdc00 + (v & 0x3ff)];
}

const hex2 = (n) => n.toString(16).toUpperCase().padStart(2, '0');
const hex4 = (n) => n.toString(16).toUpperCase().padStart(4, '0');

function parseCodePoint(token, base) {
  let t = token.trim();
  let radix;
  if (base === 'auto') {
    if (/^0x/i.test(t)) { radix = 16; t = t.slice(2); }
    else if (/^0b/i.test(t)) { radix = 2; t = t.slice(2); }
    else if (/^0o/i.test(t)) { radix = 8; t = t.slice(2); }
    else radix = 10;
  } else {
    radix = { decimal: 10, hexadecimal: 16, binary: 2, octal: 8 }[base] || 10;
    if (radix === 16 && /^0x/i.test(t)) t = t.slice(2);
    if (radix === 2 && /^0b/i.test(t)) t = t.slice(2);
    if (radix === 8 && /^0o/i.test(t)) t = t.slice(2);
  }
  const n = parseInt(t, radix);
  return Number.isNaN(n) ? null : n;
}

/**
 * Number(s) to multi-encoding. Interprets each input number as a Unicode code
 * point and renders it in many standard forms. base: decimal | hexadecimal |
 * binary | octal | auto.
 */
export function numberToEncodings(input, base = 'decimal') {
  const tokens = parseTokens(input);
  if (tokens.length === 0) return '';

  const blocks = tokens.map(token => {
    const cp = parseCodePoint(token, base);
    if (cp === null) return `[${token}]\n  Error: not a valid number`;
    if (cp < 0 || cp > 0x10ffff) return `[${token}]\n  Error: code point out of range (0 - 0x10FFFF)`;

    const lines = [];
    const header = `U+${cp.toString(16).toUpperCase().padStart(4, '0')} (decimal ${cp})`;

    if (cp >= 0xd800 && cp <= 0xdfff) {
      lines.push(header);
      lines.push('  Note: surrogate code point (0xD800-0xDFFF) - not a valid standalone character');
      lines.push(`  Decimal:        ${cp}`);
      lines.push(`  Hex:            U+${cp.toString(16).toUpperCase().padStart(4, '0')}`);
      lines.push(`  Binary:         ${cp.toString(2)}`);
      return lines.join('\n');
    }

    const utf8 = utf8BytesForCodePoint(cp);
    const utf16 = utf16UnitsForCodePoint(cp);
    const char = String.fromCodePoint(cp);

    lines.push(header);
    lines.push(`  Character:      ${cp === 10 ? '\\n (newline)' : cp === 9 ? '\\t (tab)' : cp === 0 ? '\\0 (null)' : char}`);
    lines.push(`  Decimal:        ${cp}`);
    lines.push(`  Hex:            U+${cp.toString(16).toUpperCase().padStart(4, '0')}`);
    lines.push(`  Octal:          ${cp.toString(8)}`);
    lines.push(`  Binary:         ${cp.toString(2)}`);
    lines.push(`  UTF-8:          ${utf8.map(hex2).join(' ')}`);
    lines.push(`  UTF-16LE:       ${utf16.map(u => hex2(u & 0xff) + ' ' + hex2(u >> 8)).join(' ')}`);
    lines.push(`  UTF-16BE:       ${utf16.map(u => hex2(u >> 8) + ' ' + hex2(u & 0xff)).join(' ')}`);
    lines.push(`  UTF-32LE:       ${hex2(cp & 0xff)} ${hex2((cp >> 8) & 0xff)} ${hex2((cp >> 16) & 0xff)} ${hex2((cp >> 24) & 0xff)}`);
    lines.push(`  UTF-32BE:       ${hex2((cp >> 24) & 0xff)} ${hex2((cp >> 16) & 0xff)} ${hex2((cp >> 8) & 0xff)} ${hex2(cp & 0xff)}`);
    lines.push(`  HTML decimal:   &#${cp};`);
    lines.push(`  HTML hex:       &#x${cp.toString(16).toUpperCase()};`);
    lines.push(`  JS escape:      ${cp <= 0xffff ? '\\u' + hex4(cp) : utf16.map(u => '\\u' + hex4(u)).join('') + '  (or \\u{' + cp.toString(16).toUpperCase() + '})'}`);
    lines.push(`  Python escape:  ${cp <= 0xff ? '\\x' + hex2(cp) : cp <= 0xffff ? '\\u' + hex4(cp) : '\\U' + cp.toString(16).toUpperCase().padStart(8, '0')}`);
    lines.push(`  Percent (UTF-8):${' ' + utf8.map(b => '%' + hex2(b)).join('')}`);
    lines.push(`  Base64 (UTF-8): ${btoa(utf8.map(b => String.fromCharCode(b)).join(''))}`);

    return lines.join('\n');
  });

  return blocks.join('\n\n');
}