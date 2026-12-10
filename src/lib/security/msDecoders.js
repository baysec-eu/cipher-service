// Malware-format decoders:
//   - Microsoft Script Encoder (VBE / JSE) decode + encode
//   - Flask / itsdangerous session cookie decode + sign/verify/forge
//
// Browser-safe: Web Crypto for HMAC-SHA1 and SHA-1, pako for zlib. No throwing
// on attacker-controlled input - malformed data returns an explanatory string.

import pako from 'pako';

// ===========================================================================
// Microsoft Script Encoder (VBScript.Encode / JScript.Encode, .vbe / .jse)
//
// Substitution tables are the public ones (Didier Stevens' decode-vbe.py,
// derived from the original decode.vbs). Each encoded byte maps to one of three
// possible decoded chars; which one is chosen cycles via dCombination[idx % 64].
// ===========================================================================

// dDecode[byteValue] = three-character string (combination 0, 1, 2).
const DDECODE = {
  9: '\x57\x6E\x7B', 10: '\x4A\x4C\x41', 11: '\x0B\x0B\x0B', 12: '\x0C\x0C\x0C',
  13: '\x4A\x4C\x41', 14: '\x0E\x0E\x0E', 15: '\x0F\x0F\x0F', 16: '\x10\x10\x10',
  17: '\x11\x11\x11', 18: '\x12\x12\x12', 19: '\x13\x13\x13', 20: '\x14\x14\x14',
  21: '\x15\x15\x15', 22: '\x16\x16\x16', 23: '\x17\x17\x17', 24: '\x18\x18\x18',
  25: '\x19\x19\x19', 26: '\x1A\x1A\x1A', 27: '\x1B\x1B\x1B', 28: '\x1C\x1C\x1C',
  29: '\x1D\x1D\x1D', 30: '\x1E\x1E\x1E', 31: '\x1F\x1F\x1F', 32: '\x2E\x2D\x32',
  33: '\x47\x75\x30', 34: '\x7A\x52\x21', 35: '\x56\x60\x29', 36: '\x42\x71\x5B',
  37: '\x6A\x5E\x38', 38: '\x2F\x49\x33', 39: '\x26\x5C\x3D', 40: '\x49\x62\x58',
  41: '\x41\x7D\x3A', 42: '\x34\x29\x35', 43: '\x32\x36\x65', 44: '\x5B\x20\x39',
  45: '\x76\x7C\x5C', 46: '\x72\x7A\x56', 47: '\x43\x7F\x73', 48: '\x38\x6B\x66',
  49: '\x39\x63\x4E', 50: '\x70\x33\x45', 51: '\x45\x2B\x6B', 52: '\x68\x68\x62',
  53: '\x71\x51\x59', 54: '\x4F\x66\x78', 55: '\x09\x76\x5E', 56: '\x62\x31\x7D',
  57: '\x44\x64\x4A', 58: '\x23\x54\x6D', 59: '\x75\x43\x71', 60: '\x4A\x4C\x41',
  61: '\x7E\x3A\x60', 62: '\x4A\x4C\x41', 63: '\x5E\x7E\x53', 64: '\x40\x4C\x40',
  65: '\x77\x45\x42', 66: '\x4A\x2C\x27', 67: '\x61\x2A\x48', 68: '\x5D\x74\x72',
  69: '\x22\x27\x75', 70: '\x4B\x37\x31', 71: '\x6F\x44\x37', 72: '\x4E\x79\x4D',
  73: '\x3B\x59\x52', 74: '\x4C\x2F\x22', 75: '\x50\x6F\x54', 76: '\x67\x26\x6A',
  77: '\x2A\x72\x47', 78: '\x7D\x6A\x64', 79: '\x74\x39\x2D', 80: '\x54\x7B\x20',
  81: '\x2B\x3F\x7F', 82: '\x2D\x38\x2E', 83: '\x2C\x77\x4C', 84: '\x30\x67\x5D',
  85: '\x6E\x53\x7E', 86: '\x6B\x47\x6C', 87: '\x66\x34\x6F', 88: '\x35\x78\x79',
  89: '\x25\x5D\x74', 90: '\x21\x30\x43', 91: '\x64\x23\x26', 92: '\x4D\x5A\x76',
  93: '\x52\x5B\x25', 94: '\x63\x6C\x24', 95: '\x3F\x48\x2B', 96: '\x7B\x55\x28',
  97: '\x78\x70\x23', 98: '\x29\x69\x41', 99: '\x28\x2E\x34', 100: '\x73\x4C\x09',
  101: '\x59\x21\x2A', 102: '\x33\x24\x44', 103: '\x7F\x4E\x3F', 104: '\x6D\x50\x77',
  105: '\x55\x09\x3B', 106: '\x53\x56\x55', 107: '\x7C\x73\x69', 108: '\x3A\x35\x61',
  109: '\x5F\x61\x63', 110: '\x65\x4B\x50', 111: '\x46\x58\x67', 112: '\x58\x3B\x51',
  113: '\x31\x57\x49', 114: '\x69\x22\x4F', 115: '\x6C\x6D\x46', 116: '\x5A\x4D\x68',
  117: '\x48\x25\x7C', 118: '\x27\x28\x36', 119: '\x5C\x46\x70', 120: '\x3D\x4A\x6E',
  121: '\x24\x32\x7A', 122: '\x79\x41\x2F', 123: '\x37\x3D\x5F', 124: '\x60\x5F\x4B',
  125: '\x51\x4F\x5A', 126: '\x20\x42\x2C', 127: '\x36\x65\x57'
};

const DCOMBINATION = [
  0, 1, 2, 0, 1, 2, 1, 2, 2, 1, 2, 1, 0, 2, 1, 2,
  0, 2, 1, 2, 0, 0, 1, 2, 2, 1, 0, 2, 1, 2, 2, 1,
  0, 0, 2, 1, 2, 1, 2, 0, 2, 0, 0, 1, 2, 0, 2, 1,
  0, 2, 1, 2, 0, 0, 1, 2, 2, 0, 0, 1, 2, 0, 2, 1
];

// Build the inverse table: ENCODE[combination][decodedChar] = encodedByte.
// Only encoded bytes that the decoder actually transforms are usable
// (byte === 9 or 32..127, excluding 60/62/64 which are escaped literals).
const ENCODE_TABLE = [{}, {}, {}];
(function buildEncodeTable() {
  for (const key of Object.keys(DDECODE)) {
    const e = parseInt(key, 10);
    const transformed = (e === 9 || (e > 31 && e < 128)) && e !== 60 && e !== 62 && e !== 64;
    if (!transformed) continue;
    const triple = DDECODE[e];
    for (let c = 0; c < 3; c++) {
      const decodedChar = triple.charCodeAt(c);
      // first writer wins -> deterministic, reversible mapping
      if (ENCODE_TABLE[c][decodedChar] === undefined) ENCODE_TABLE[c][decodedChar] = e;
    }
  }
})();

// Escape sequences present in the encoded stream.
const ENC_ESCAPES = { '@&': 10, '@#': 13, '@*': 62, '@!': 60, '@$': 64 };
const DEC_ESCAPES = { 10: '@&', 13: '@#', 62: '@*', 60: '@!', 64: '@$' };

const WRAPPER_RE = /#@~\^[\s\S]{6}==([\s\S]*)[\s\S]{6}==\^#~@/;

// Decode the inner (already-unwrapped) encoded stream.
function decodeStream(data) {
  // replace the two-char escape sequences first (matches decode-vbe.py order)
  const replaced = String(data)
    .replace(/@&/g, '\x0a')
    .replace(/@#/g, '\x0d')
    .replace(/@\*/g, '>')
    .replace(/@!/g, '<')
    .replace(/@\$/g, '@');
  let result = '';
  let index = -1;
  for (let i = 0; i < replaced.length; i++) {
    let char = replaced[i];
    const byte = char.charCodeAt(0);
    if (byte < 128) index += 1;
    if ((byte === 9 || (byte > 31 && byte < 128)) && byte !== 60 && byte !== 62 && byte !== 64) {
      const triple = DDECODE[byte];
      if (triple) char = triple[DCOMBINATION[index % 64]];
    }
    result += char;
  }
  return result;
}

export function vbeDecode(input) {
  const text = String(input == null ? '' : input);
  const m = text.match(WRAPPER_RE);
  const stream = m ? m[1] : text; // allow pasting the inner block directly
  try {
    return decodeStream(stream);
  } catch (e) {
    return `Error: could not decode VBE/JSE stream (${e.message})`;
  }
}

// Encode plaintext back into a valid #@~^...^#~@ container (inverse of decode).
function encodeStream(plain) {
  let out = '';
  let index = -1;
  for (let i = 0; i < plain.length; i++) {
    const b = plain.charCodeAt(i);
    if (DEC_ESCAPES[b] !== undefined) {
      // escaped literal: the post-replacement byte (<128) advances the index
      index += 1;
      out += DEC_ESCAPES[b];
    } else if ((b === 9 || (b > 31 && b < 128)) && b !== 60 && b !== 62 && b !== 64) {
      index += 1; // the emitted encoded byte is < 128
      const c = DCOMBINATION[index % 64];
      const e = ENCODE_TABLE[c][b];
      if (e === undefined) {
        // not representable at this combination (should not happen for ASCII)
        out += String.fromCharCode(b);
      } else {
        out += String.fromCharCode(e);
      }
    } else {
      // pass-through literal; advances index only when < 128
      if (b < 128) index += 1;
      out += String.fromCharCode(b);
    }
  }
  return out;
}

export function vbeEncode(input) {
  const plain = String(input == null ? '' : input);
  const stream = encodeStream(plain);
  // 6-char length/checksum fields are ignored by decoders; use fixed fillers.
  return `#@~^AAAAAA==${stream}AAAAAA==^#~@`;
}

// ===========================================================================
// Flask / itsdangerous session cookies
//
// Cookie layout:  <payload>.<timestamp>.<signature>
//   payload    : base64url of the JSON; if it begins with '.', the bytes after
//                the dot are zlib-compressed.
//   timestamp  : base64url big-endian seconds since itsdangerous EPOCH.
//   signature  : base64url HMAC-SHA1 over "<payload>.<timestamp>".
//
// Flask's session signer (flask.sessions.SecureCookieSessionInterface):
//   HMAC-SHA1, salt "cookie-session", key_derivation "hmac"
//   => derived_key = HMAC-SHA1(secret_key, salt)
// (Flask overrides itsdangerous' default "django-concat" to "hmac".)
// ===========================================================================

const ITSDANGEROUS_EPOCH = 1293840000; // 2011-01-01T00:00:00Z

function b64urlDecodeToBytes(str) {
  let s = String(str).replace(/-/g, '+').replace(/_/g, '/');
  while (s.length % 4) s += '=';
  const bin = atob(s);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function b64urlEncodeFromBytes(bytes) {
  let bin = '';
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function utf8ToBytes(str) {
  if (typeof TextEncoder !== 'undefined') return new TextEncoder().encode(String(str));
  return new Uint8Array(Array.from(unescape(encodeURIComponent(String(str)))).map(c => c.charCodeAt(0)));
}

function bytesToUtf8(bytes) {
  if (typeof TextDecoder !== 'undefined') return new TextDecoder().decode(bytes);
  let s = '';
  for (let i = 0; i < bytes.length; i++) s += String.fromCharCode(bytes[i]);
  return s;
}

function asciiToBytes(str) {
  const out = new Uint8Array(str.length);
  for (let i = 0; i < str.length; i++) out[i] = str.charCodeAt(i) & 0xff;
  return out;
}

function splitCookie(cookie) {
  const c = String(cookie).trim();
  const i2 = c.lastIndexOf('.');
  if (i2 < 0) throw new Error('Not a signed cookie (no "." separators)');
  const signature = c.slice(i2 + 1);
  const rest = c.slice(0, i2);
  const i1 = rest.lastIndexOf('.');
  if (i1 < 0) throw new Error('Not a timed cookie (need payload.timestamp.signature)');
  const timestamp = rest.slice(i1 + 1);
  const payload = rest.slice(0, i1);
  return { payload, timestamp, signature };
}

function decodePayload(payload) {
  let p = payload;
  let compressed = false;
  if (p.startsWith('.')) { compressed = true; p = p.slice(1); }
  let bytes = b64urlDecodeToBytes(p);
  if (compressed) bytes = pako.inflate(bytes);
  return bytesToUtf8(bytes);
}

function decodeTimestamp(ts) {
  const bytes = b64urlDecodeToBytes(ts);
  let n = 0;
  for (let i = 0; i < bytes.length; i++) n = n * 256 + bytes[i];
  const unix = n + ITSDANGEROUS_EPOCH;
  return { raw: n, unix, iso: new Date(unix * 1000).toISOString() };
}

export function flaskSessionDecode(input) {
  try {
    const { payload, timestamp, signature } = splitCookie(input);
    const json = decodePayload(payload);
    let pretty = json;
    try { pretty = JSON.stringify(JSON.parse(json), null, 2); } catch { /* keep raw */ }
    const t = decodeTimestamp(timestamp);
    return [
      'Payload (JSON):',
      pretty,
      '',
      `Timestamp: ${t.unix} (${t.iso})`,
      `Signature: ${signature}`,
      '',
      'Note: signature NOT verified (no key). Use Flask Session Sign/Verify to check or forge.'
    ].join('\n');
  } catch (e) {
    return `Error: could not decode Flask session cookie (${e.message})`;
  }
}

// derive_key per Flask's "hmac" derivation: HMAC-SHA1(secret_key, salt)
async function deriveKey(secret, salt) {
  // secret: UTF-8 text (default) or bytes read per Secret format
  return await hmacSha1(secret instanceof Uint8Array ? secret : utf8ToBytes(secret), asciiToBytes(salt));
}

async function hmacSha1(keyBytes, dataBytes) {
  const key = await crypto.subtle.importKey('raw', keyBytes, { name: 'HMAC', hash: 'SHA-1' }, false, ['sign']);
  const sig = await crypto.subtle.sign('HMAC', key, dataBytes);
  return new Uint8Array(sig);
}

async function signValue(value, secret, salt) {
  const derived = await deriveKey(secret, salt);
  const mac = await hmacSha1(derived, asciiToBytes(value));
  return b64urlEncodeFromBytes(mac);
}

function timestampB64(unixSeconds) {
  let n = Math.floor(unixSeconds) - ITSDANGEROUS_EPOCH;
  if (n < 0) n = 0;
  const bytes = [];
  // big-endian, minimal length (itsdangerous int_to_bytes)
  if (n === 0) bytes.push(0);
  while (n > 0) { bytes.unshift(n & 0xff); n = Math.floor(n / 256); }
  return b64urlEncodeFromBytes(new Uint8Array(bytes));
}

// flaskMode: 'verify' (input = cookie) or 'forge'/'sign' (input = JSON payload).
export async function flaskSessionVerify(input, flaskSecret, flaskMode, flaskSalt) {
  const secret = flaskSecret instanceof Uint8Array ? flaskSecret : String(flaskSecret == null ? '' : flaskSecret);
  const salt = flaskSalt ? String(flaskSalt) : 'cookie-session';
  const mode = flaskMode === 'forge' || flaskMode === 'sign' ? 'forge' : 'verify';
  try {
    if (mode === 'forge') {
      let payloadJson = String(input == null ? '' : input).trim();
      if (payloadJson === '') payloadJson = '{}';
      // normalise/compact (fail clearly if not JSON)
      let obj;
      try { obj = JSON.parse(payloadJson); } catch { throw new Error('Payload must be valid JSON for forging'); }
      const compact = JSON.stringify(obj);
      const payloadB64 = b64urlEncodeFromBytes(utf8ToBytes(compact));
      const ts = timestampB64(Date.now() / 1000);
      const value = `${payloadB64}.${ts}`;
      const sig = await signValue(value, secret, salt);
      const cookie = `${value}.${sig}`;
      return [
        'Forged Flask session cookie:',
        cookie,
        '',
        `Payload: ${compact}`,
        `Salt: ${salt}  |  HMAC-SHA1  |  key_derivation: django-concat`
      ].join('\n');
    }
    // verify
    const { payload, timestamp, signature } = splitCookie(input);
    const value = `${payload}.${timestamp}`;
    const expected = await signValue(value, secret, salt);
    const valid = expected === signature;
    let json = '(could not decode payload)';
    try { json = decodePayload(payload); try { json = JSON.stringify(JSON.parse(json)); } catch { /* raw */ } } catch { /* ignore */ }
    const t = (() => { try { return decodeTimestamp(timestamp).iso; } catch { return '(unparseable)'; } })();
    return [
      `Signature: ${valid ? 'VALID' : 'INVALID'}`,
      `Expected: ${expected}`,
      `Got:      ${signature}`,
      '',
      `Payload: ${json}`,
      `Issued:  ${t}`
    ].join('\n');
  } catch (e) {
    return `Error: ${e.message}`;
  }
}
