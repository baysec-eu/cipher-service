import { trimEndSet } from './util/trimEnd.js';
import { isKnownTld, FILE_EXTS } from './util/tlds.js';
// Data Extraction Operations - Extract structured data from text
// Similar to CyberChef's data extraction capabilities

// Email extraction
export function extractEmails(text) {
  const emailRegex = /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b/g;
  const matches = text.match(emailRegex);
  return matches ? Array.from(new Set(matches)).join('\n') : '';
}

// IP address extraction (IPv4 and IPv6)
function isIPv6(c) {
  let s = c.replace(/%[\w.-]+$/, '');
  if (!/[0-9a-fA-F]/.test(s) || (s.match(/::/g) || []).length > 1 || /:::/.test(s)) return false;
  let tailGroups = 0;
  const v4 = s.match(/:((?:\d{1,3}\.){3}\d{1,3})$/);
  if (v4) {
    if (!v4[1].split('.').every(o => Number(o) <= 255)) return false;
    s = s.slice(0, -v4[1].length) + '0:0';
    tailGroups = 0;
  }
  const hasGap = s.includes('::');
  const parts = s.split('::');
  const groups = parts.flatMap(p => (p === '' ? [] : p.split(':')));
  if (!groups.every(g => /^[0-9a-fA-F]{1,4}$/.test(g))) return false;
  const n = groups.length + tailGroups;
  return hasGap ? n <= 7 : n === 8;
}

export function extractIPs(text) {
  const src = String(text ?? '');
  // IPv4: four dotted octets, not part of a longer dotted/numeric run
  const ipv4Regex = /(?<![\d.])(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?!\.?\d)/g;
  // IPv6 candidates: hex groups and colons (optionally ending in IPv4 / zone id),
  // then validated strictly so MAC addresses, times and fragments are rejected.
  const ipv6Regex = /(?<![0-9A-Za-z:.])[0-9A-Fa-f:]*:[0-9A-Fa-f:]*(?:(?:\d{1,3}\.){3}\d{1,3})?(?:%[\w.-]+)?(?![0-9A-Za-z:]|\.\d)/g;

  const ipv6Matches = (src.match(ipv6Regex) || []).filter(c => c.includes(':') && isIPv6(c));
  // IPv4 addresses embedded in an IPv6 address (::ffff:a.b.c.d) are not listed twice
  const rest = src.replace(ipv6Regex, m => (m.includes(':') && isIPv6(m) ? ' ' : m));
  const ipv4Matches = rest.match(ipv4Regex) || [];

  const allIPs = [...ipv4Matches, ...ipv6Matches];
  return allIPs.length > 0 ? Array.from(new Set(allIPs)).join('\n') : '';
}

// URL extraction. A URL runs until whitespace or a character that cannot be in
// a bare URL; sentence punctuation after it (. , ; : ! ?) and closing brackets
// or quotes without a matching opener inside the URL are not part of it.
function trimUrlTail(url) {
  const pairs = { ')': '(', ']': '[', '}': '{', '>': '<' };
  let u = url;
  for (;;) {
    const last = u[u.length - 1];
    if (/[.,;:!?]/.test(last)) { u = u.slice(0, -1); continue; }
    if (pairs[last]) {
      const opens = u.split(pairs[last]).length - 1;
      const closes = u.split(last).length - 1;
      if (closes > opens) { u = u.slice(0, -1); continue; }
    }
    if (last === '"' || last === "'" || last === '”' || last === '’') {
      const count = u.split(last).length - 1;
      if (count % 2 === 1) { u = u.slice(0, -1); continue; }
    }
    return u;
  }
}

export function extractURLs(text) {
  const src = String(text ?? '');
  const urlRegex = /\bhttps?:\/\/[^\s<>"'`“”]+/gi;
  const matches = (src.match(urlRegex) || []).map(trimUrlTail).filter(u => /^https?:\/\/[^/?#]+/i.test(u) && !/^https?:\/\/$/i.test(u));
  return matches.length ? Array.from(new Set(matches)).join('\n') : '';
}

// Phone number extraction (multiple formats)
// A candidate needs phone structure (optional +country code, optional area
// code in parentheses, digit groups joined by space / dash / dot) and 7-15
// digits in total. Numbers glued to letters, IPs, dates, hashes and UUID
// fragments are not reported.
export function extractPhoneNumbers(text) {
  const src = String(text ?? '');
  const phoneRegex = /(?<![\w.+:/@#-])(?:\+\d{1,3}[\s.-]?)?(?:\(\d{1,4}\)[\s.-]?)?\d{2,4}(?:[\s.-]\d{2,4}){1,4}(?![\w@]|[.:/-]\w)|(?<![\w.+:/@#-])\+\d{7,15}(?![\w.:/@-]?\w)/g;
  const matches = (src.match(phoneRegex) || []).map(m => m.trim()).filter(m => {
    const digits = m.replace(/\D/g, '');
    if (digits.length < 7 || digits.length > 15) return false;
    if (/^\d{1,3}(\.\d{1,3}){3}$/.test(m)) return false; // IPv4
    if (/^\d{4}[-./]\d{1,2}[-./]\d{1,2}$|^\d{1,2}[-./]\d{1,2}[-./]\d{2,4}$/.test(m)) return false; // dates
    // Without + or parentheses require at least two separated groups and 7+ digits
    if (!/[+(]/.test(m) && !/[\s.-]/.test(m)) return false;
    return true;
  });
  return matches.length ? Array.from(new Set(matches)).join('\n') : '';
}

// Hash extraction (MD5, SHA1, SHA256, etc.)
export function extractHashes(text) {
  const hashRegexes = {
    md5: /\b[a-fA-F0-9]{32}\b/g,
    sha1: /\b[a-fA-F0-9]{40}\b/g,
    sha256: /\b[a-fA-F0-9]{64}\b/g,
    sha512: /\b[a-fA-F0-9]{128}\b/g
  };
  
  const results = [];
  
  for (const [type, regex] of Object.entries(hashRegexes)) {
    const matches = text.match(regex);
    if (matches) {
      matches.forEach(hash => {
        results.push(`${type.toUpperCase()}: ${hash}`);
      });
    }
  }
  
  return results.length > 0 ? Array.from(new Set(results)).join('\n') : '';
}

// Credit card number extraction
export function extractCreditCardNumbers(text) {
  // Basic credit card patterns (Luhn algorithm validation would be ideal)
  const ccRegex = /\b(?:\d{4}[-\s]?){3}\d{4}\b|\b\d{13,19}\b/g;
  const matches = text.match(ccRegex);
  
  if (!matches) return '';
  
  // Filter for likely credit card numbers (basic validation)
  const filtered = matches.filter(match => {
    const digits = match.replace(/[-\s]/g, '');
    return digits.length >= 13 && digits.length <= 19 && /^\d+$/.test(digits);
  });
  
  return filtered.length > 0 ? Array.from(new Set(filtered)).join('\n') : '';
}

// MAC address extraction
export function extractMACAddresses(text) {
  const macRegex = /\b[0-9A-Fa-f]{2}[:-][0-9A-Fa-f]{2}[:-][0-9A-Fa-f]{2}[:-][0-9A-Fa-f]{2}[:-][0-9A-Fa-f]{2}[:-][0-9A-Fa-f]{2}\b/g;
  const matches = text.match(macRegex);
  return matches ? Array.from(new Set(matches)).join('\n') : '';
}

// Domain extraction: full hostnames (any number of labels), so multi-label
// public suffixes such as example.co.uk are kept intact. Defanged dots
// ("[.]", "(.)", "{.}", "[dot]") and schemes ("hxxp", "[:]//") are read as
// the real thing first. The last label must be a known TLD; file names such
// as "update.bin" or "readme.txt" are not domains, and a TLD that is also a
// file extension (zip, mov, sh, py ...) counts only in a URL host, after
// "www." or with 3+ labels. Hosts of e-mail addresses are included.
function refangForDomains(s) {
  return s
    .replace(/\s*(?:\[\s*(?:\.|dot)\s*\]|\(\s*(?:\.|dot)\s*\)|\{\s*(?:\.|dot)\s*\})\s*/gi, '.')
    .replace(/\[(:\/\/|:)\]/g, '$1')
    .replace(/\bh(?:xx|tt)p(s?)(?=:\/\/)/gi, 'http$1')
    .replace(/\bfxp(?=:\/\/)/gi, 'ftp');
}

export function extractDomains(text) {
  const src = refangForDomains(String(text ?? ''));
  const domainRegex = /(?<![A-Za-z0-9.-])(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+(?:[A-Za-z]{2,63}|xn--[A-Za-z0-9-]{2,59})(?![A-Za-z0-9-]|\.[A-Za-z0-9])/g;
  const out = new Set();
  for (const m of src.matchAll(domainRegex)) {
    const host = m[0].toLowerCase();
    const labels = host.split('.');
    const tld = labels[labels.length - 1];
    if (!isKnownTld(tld)) continue;
    if (FILE_EXTS.has(tld)) {
      const inUrlHost = /[A-Za-z][A-Za-z0-9+.-]*:\/\/(?:[^\s/@]*@)?$/.test(src.slice(Math.max(0, m.index - 300), m.index));
      if (!inUrlHost && labels[0] !== 'www' && labels.length < 3) continue;
    }
    out.add(host);
  }
  return Array.from(out).join('\n');
}

// File paths extraction
export function extractFilePaths(text) {
  // Windows and Unix file paths
  const pathRegex = /(?:[a-zA-Z]:)?[\\\/](?:[^\\\/\n\r]+[\\\/])*[^\\\/\n\r]*|\/(?:[^\/\n\r]+\/)*[^\/\n\r]*/g;
  const matches = text.match(pathRegex);
  
  if (!matches) return '';
  
  // Filter out short or unlikely paths
  const filtered = matches.filter(path => 
    path.length > 3 && 
    (path.includes('/') || path.includes('\\')) &&
    !path.match(/^[\/\\]+$/) // Not just separators
  );
  
  return filtered.length > 0 ? Array.from(new Set(filtered)).join('\n') : '';
}

// Registry keys extraction (Windows)
export function extractRegistryKeys(text) {
  const regKeyRegex = /\b(?:HKEY_[A-Z_]+|HKLM|HKCU|HKCR|HKU|HKCC)\\[\\a-zA-Z0-9_\s.-]+/g;
  const matches = text.match(regKeyRegex);
  return matches ? Array.from(new Set(matches)).join('\n') : '';
}

// UUID extraction
export function extractUUIDs(text) {
  const uuidRegex = /\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b/g;
  const matches = text.match(uuidRegex);
  return matches ? Array.from(new Set(matches)).join('\n') : '';
}

// Base64 strings extraction
export function extractBase64(text) {
  const src = String(text ?? '');
  // Base64 pattern (minimum 16 chars to avoid false positives); boundaries are
  // lookarounds so trailing "=" padding is kept.
  const base64Regex = /(?<![A-Za-z0-9+/=_-])[A-Za-z0-9+/]{16,}={0,2}(?![A-Za-z0-9+/=_-])/g;
  const matches = src.match(base64Regex);

  if (!matches) return '';

  const filtered = matches.filter(str => {
    if (str.length % 4 !== 0) return false;
    const body = trimEndSet(str, '=');
    if (/^[0-9a-fA-F]+$/.test(body)) return false;      // hex digests / hex strings
    if (/^\d+$/.test(body)) return false;
    if (str.startsWith('/') || str.includes('//')) return false; // paths, URLs
    // real base64 mixes character classes
    const classes = [/[A-Z]/, /[a-z]/, /[0-9+/]/].filter(r => r.test(body)).length;
    if (classes < 2) return false;
    try { atob(str); } catch { return false; }
    return true;
  });

  return filtered.length > 0 ? Array.from(new Set(filtered)).join('\n') : '';
}

// Social Security Numbers (SSN) extraction
export function extractSSNs(text) {
  const ssnRegex = /\b\d{3}-?\d{2}-?\d{4}\b/g;
  const matches = text.match(ssnRegex);
  return matches ? Array.from(new Set(matches)).join('\n') : '';
}

// Coordinates extraction (latitude/longitude)
export function extractCoordinates(text) {
  // Decimal degrees format
  const coordRegex = /-?\d{1,3}\.\d+,\s*-?\d{1,3}\.\d+/g;
  const matches = text.match(coordRegex);
  return matches ? Array.from(new Set(matches)).join('\n') : '';
}

// Bitcoin addresses extraction
export function extractBitcoinAddresses(text) {
  // Bitcoin address patterns
  const btcRegex = /\b[13][a-km-zA-HJ-NP-Z1-9]{25,34}\b|bc1[a-z0-9]{39,59}/g;
  const matches = text.match(btcRegex);
  return matches ? Array.from(new Set(matches)).join('\n') : '';
}

// Extract all types at once
export function extractAll(text) {
  const results = [];
  
  const extractors = {
    'Emails': extractEmails,
    'IP Addresses': extractIPs,
    'URLs': extractURLs,
    'Phone Numbers': extractPhoneNumbers,
    'Hashes': extractHashes,
    'MAC Addresses': extractMACAddresses,
    'Domains': extractDomains,
    'File Paths': extractFilePaths,
    'UUIDs': extractUUIDs,
    'Base64 Strings': extractBase64,
    'Bitcoin Addresses': extractBitcoinAddresses
  };
  
  for (const [type, extractor] of Object.entries(extractors)) {
    const extracted = extractor(text);
    if (extracted) {
      results.push(`=== ${type} ===`);
      results.push(extracted);
      results.push('');
    }
  }
  
  return results.join('\n');
}

// Statistics about extractions
export function extractionStats(text) {
  const stats = {
    emails: (extractEmails(text).match(/\n/g) || []).length + (extractEmails(text) ? 1 : 0),
    ips: (extractIPs(text).match(/\n/g) || []).length + (extractIPs(text) ? 1 : 0),
    urls: (extractURLs(text).match(/\n/g) || []).length + (extractURLs(text) ? 1 : 0),
    phones: (extractPhoneNumbers(text).match(/\n/g) || []).length + (extractPhoneNumbers(text) ? 1 : 0),
    hashes: (extractHashes(text).match(/\n/g) || []).length + (extractHashes(text) ? 1 : 0),
    domains: (extractDomains(text).match(/\n/g) || []).length + (extractDomains(text) ? 1 : 0)
  };
  
  // Adjust counts (subtract 1 if empty string returned)
  Object.keys(stats).forEach(key => {
    if (stats[key] === 1) {
      const extractor = {
        emails: extractEmails,
        ips: extractIPs,
        urls: extractURLs,
        phones: extractPhoneNumbers,
        hashes: extractHashes,
        domains: extractDomains
      }[key];
      if (!extractor(text)) stats[key] = 0;
    }
  });
  
  return Object.entries(stats)
    .filter(([_, count]) => count > 0)
    .map(([type, count]) => `${type}: ${count}`)
    .join('\n') || 'No structured data found';
}

// Export all extraction functions
export const extractors = {
  all: extractAll,
  emails: extractEmails,
  ips: extractIPs,
  urls: extractURLs,
  phoneNumbers: extractPhoneNumbers,
  hashes: extractHashes,
  creditCardNumbers: extractCreditCardNumbers,
  macAddresses: extractMACAddresses,
  domains: extractDomains,
  filePaths: extractFilePaths,
  registryKeys: extractRegistryKeys,
  uuids: extractUUIDs,
  base64: extractBase64,
  ssns: extractSSNs,
  coordinates: extractCoordinates,
  bitcoinAddresses: extractBitcoinAddresses,
  stats: extractionStats
};