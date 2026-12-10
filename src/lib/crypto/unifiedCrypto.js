// Unified Crypto Operations
// Single operation per algorithm with intelligent parameter handling

import CryptoJS from 'crypto-js';
import { toBytes, fromBytes, readField, autoReadings, hexToBytesStrict, base64ToBytesStrict } from './paramBytes.js';
import { trimEndSet } from '../util/trimEnd.js';
import { boundedInt, splitAead, ctTag, tagFieldBytes } from './aeadLayout.js';
import { pkcs7Unpad, blockCipherTransform } from '../cipher/blockciphers/_modes.js';
import { des, tripleDes, blowfish } from '../cipher/blockciphers/legacy.js';

// IV bytes through the shared field reader: 'auto' (default) takes the one
// reading (hex / Base64 / text) whose length fits the mode, errors when none
// or several fit; text / hex / base64 / file are explicit (paramBytes.js).
function ivBytesOf(iv, ivFormat, mode = 'CBC', ivLen = 16) {
  return readField(iv, String(ivFormat || 'auto').toLowerCase(), { label: 'IV', alg: `AES-${mode}`, sizes: [ivLen] });
}

/**
 * Key bytes (the shared strict reader, paramBytes.js readField).
 * options: { format, label, alg, sizes } - with `sizes` an Auto key is read
 * the one way whose length fits (several fitting is an error naming them);
 * without (XOR) Auto is hex, else Base64, else text.
 */
export function parseKey(key, options = {}) {
  if (key === undefined || key === null || key === '') return null;
  const { format = 'auto', label = 'Key', alg, sizes } = options;
  if (key instanceof Uint8Array) return key;
  if (typeof key !== 'string') return new Uint8Array(key);
  const f = String(format || 'auto').toLowerCase();
  if (f === 'auto' && sizes === undefined) return autoReadings(key)[0].bytes;
  return readField(key, f === 'utf8' ? 'text' : f, { label, alg, sizes: sizes || null });
}

// Helper to format output
export function formatOutput(data, format = 'base64') {
  if (!(data instanceof Uint8Array)) {
    data = new Uint8Array(data);
  }
  
  switch (format) {
    case 'hex':
      return Array.from(data).map(b => b.toString(16).padStart(2, '0')).join('');
    case 'base64': {
      // Chunked: spreading a large array into fromCharCode overflows the stack.
      let bin = '';
      for (let i = 0; i < data.length; i += 0x8000) bin += String.fromCharCode.apply(null, data.subarray(i, i + 0x8000));
      return btoa(bin);
    }
    case 'bytes':
    case 'raw':
      return data;
    case 'utf8':
    case 'text':
      return new TextDecoder().decode(data);
    default:
      return btoa(Array.from({ length: Math.ceil(data.length / 0x8000) }, (_, k) => String.fromCharCode.apply(null, data.subarray(k * 0x8000, (k + 1) * 0x8000))).join(''));
  }
}

// Clear IV-size validation per mode (GCM: the nonce size, 12 by default).
function validateIvSize(mode, len, ivLen = mode === 'GCM' ? 12 : 16) {
  if (mode === 'ECB') return;
  if (len !== ivLen) throw new Error(`IV is ${len} byte${len === 1 ? '' : 's'}; AES-${mode} needs ${ivLen}`);
}

// crypto-js helpers for AES-ECB (WebCrypto has no ECB).
function bytesToWA(u8) {
  const words = [];
  for (let i = 0; i < u8.length; i++) words[i >>> 2] |= u8[i] << (24 - (i % 4) * 8);
  return CryptoJS.lib.WordArray.create(words, u8.length);
}
function waToBytes(wa) {
  const { words, sigBytes } = wa;
  const u8 = new Uint8Array(sigBytes);
  for (let i = 0; i < sigBytes; i++) u8[i] = (words[i >>> 2] >>> (24 - (i % 4) * 8)) & 0xff;
  return u8;
}

// AES-ECB (PKCS7) encrypt/decrypt. No IV. Returns outputFormat string on encrypt.
function aesEcbTransform(input, keyBytes, operation, outputFormat, plainFormat = 'text') {
  const fmt = outputFormat === 'auto' || !outputFormat ? 'base64' : outputFormat;
  const keyWA = bytesToWA(keyBytes);
  if (operation === 'encrypt') {
    const enc = CryptoJS.AES.encrypt(bytesToWA(input instanceof Uint8Array ? input : new TextEncoder().encode(String(input ?? ''))), keyWA, {
      mode: CryptoJS.mode.ECB, padding: CryptoJS.pad.Pkcs7
    });
    const ct = waToBytes(enc.ciphertext);
    if (fmt === 'raw' || fmt === 'bytes') return Array.from(ct, b => String.fromCharCode(b)).join('');
    return formatOutput(ct, fmt === 'hex' ? 'hex' : 'base64');
  }
  let ctBytes = null;
  const alts = [];
  const text = typeof input === 'string' ? ((fmt === 'raw' || fmt === 'bytes') ? input : input.trim()) : input;
  if (text instanceof Uint8Array) ctBytes = text;
  else if (fmt === 'raw' || fmt === 'bytes') ctBytes = Uint8Array.from(text, c => c.charCodeAt(0) & 0xff);
  else {
    for (const f of blobFormats(outputFormat)) {
      const b = decodeBlobAs(text, f);
      if (b && b.length && b.length % 16 === 0) {
        if (!ctBytes) ctBytes = b;
        if (isAutoBlobFormat(outputFormat)) alts.push({ data: b }); else break;
      }
    }
    if (!ctBytes) throw new Error('ECB ciphertext must be hex or base64 and a multiple of 16 bytes');
  }
  if (ctBytes.length % 16) throw new Error(`ECB ciphertext must be a multiple of 16 bytes; got ${ctBytes.length}`);
  const ecbDecrypt = (ct) => {
    const dec = CryptoJS.AES.decrypt(
      CryptoJS.lib.CipherParams.create({ ciphertext: bytesToWA(ct) }),
      keyWA,
      { mode: CryptoJS.mode.ECB, padding: CryptoJS.pad.NoPadding }
    );
    // PKCS#7 checked byte by byte (crypto-js only reads the last byte)
    try { return pkcs7Unpad(waToBytes(dec), 16); } catch { throw new Error('bad padding - wrong key, or the data is not AES-ECB'); }
  };
  if (alts.length > 1) return fromBytes(pickDecrypted(alts, (a) => ecbDecrypt(a.data)), plainFormat);
  return fromBytes(ecbDecrypt(ctBytes), plainFormat);
}

// Ciphertext format 'auto' (aes_decrypt's 'text', or none): anything but an
// explicit hex / base64 / raw choice.
function isAutoBlobFormat(fmt) {
  return !/^(hex|base64|raw|bytes)$/i.test(String(fmt || ''));
}

// Typed ciphertext in auto format that reads as both hex and base64 (and fits
// the mode): the first reading that decrypts (tag / padding check) and gives
// UTF-8 plaintext wins, else the first that decrypts (readings are in the
// order hex, Base64); none decrypting keeps the first (hex) reading's error.
function pickDecryptedFrom(results, firstErr) {
  if (!results.length) throw firstErr;
  if (results.length === 1) return results[0];
  const utf8 = new TextDecoder('utf-8', { fatal: true });
  const text = results.filter((p) => { try { utf8.decode(p); return true; } catch { return false; } });
  return text.length ? text[0] : results[0];
}
function pickDecrypted(alts, decryptOne) {
  const results = [];
  let firstErr;
  for (const a of alts) {
    try { results.push(decryptOne(a)); } catch (e) { firstErr = firstErr || e; }
  }
  return pickDecryptedFrom(results, firstErr);
}
async function pickDecryptedAsync(alts, decryptOne) {
  const results = [];
  let firstErr;
  for (const a of alts) {
    try { results.push(await decryptOne(a)); } catch (e) { firstErr = firstErr || e; }
  }
  return pickDecryptedFrom(results, firstErr);
}

// Decode a ciphertext/IV blob written as hex or base64 (standard or URL-safe).
// Returns null when the text is not valid in that encoding.
function decodeBlobAs(text, fmt) {
  const t = String(text).replace(/\s+/g, '');
  if (fmt === 'hex') {
    const h = t.replace(/^0x/i, '');
    if (!/^[0-9a-fA-F]*$/.test(h) || h.length % 2) return null;
    return new Uint8Array((h.match(/../g) || []).map(b => parseInt(b, 16)));
  }
  if (fmt === 'base64') {
    let b = t.replace(/-/g, '+').replace(/_/g, '/');
    if (!/^[A-Za-z0-9+/]*={0,2}$/.test(b)) return null;
    b = trimEndSet(b, '=');
    if (b.length % 4 === 1) return null;
    b += '='.repeat((4 - (b.length % 4)) % 4);
    try {
      const bin = atob(b);
      return Uint8Array.from(bin, c => c.charCodeAt(0));
    } catch { return null; }
  }
  return null;
}

// Candidate encodings for decrypt input: the selected format first, then the others.
function blobFormats(fmt) {
  const f = String(fmt || '').toLowerCase();
  if (f === 'hex') return ['hex', 'base64'];
  if (f === 'base64') return ['base64', 'hex'];
  return ['hex', 'base64'];
}

// Parse AES decrypt input into { iv, data }. Accepts:
//  - "iv:ciphertext" (what aes_encrypt emits) in hex or base64,
//  - ciphertext alone (IV from the IV field),
//  - the JSON object form { data, iv } (base64),
//  - raw output (binary string: IV bytes followed by ciphertext).
function parseAesDecryptInput(input, ivField, mode, outputFormat, ivFormat, nonceSize = 12) {
  const ivLen = mode === 'GCM' ? nonceSize : 16;
  const rawFmt = /^(raw|bytes|ciphertext)$/i.test(String(outputFormat || ''));
  // Raw input is a binary string: trimming would eat 0x20 / 0x0a bytes.
  const text = typeof input === 'string' ? (rawFmt ? input : input.trim()) : input;
  let fieldIv = null;
  if (ivField) {
    fieldIv = ivBytesOf(String(ivField).trim(), ivFormat, mode, ivLen);
  }
  if (text instanceof Uint8Array) {
    if (fieldIv) return { iv: fieldIv, data: text };
    return { iv: text.slice(0, ivLen), data: text.slice(ivLen) };
  }
  if (!text) throw new Error('No ciphertext: put the aes_encrypt output ("iv:ciphertext") in the input');

  if (text.startsWith('{')) {
    try {
      const obj = JSON.parse(text);
      if (obj && obj.data) {
        const data = decodeBlobAs(obj.data, 'base64') || decodeBlobAs(obj.data, 'hex');
        const iv = obj.iv ? (decodeBlobAs(obj.iv, 'base64') || decodeBlobAs(obj.iv, 'hex')) : fieldIv;
        if (data && iv) {
          validateIvSize(mode, iv.length, ivLen);
          const hexData = isAutoBlobFormat(outputFormat) && decodeBlobAs(obj.data, 'hex');
          return hexData && hexData.length !== data.length ? { iv, data, alts: [{ iv, data }, { iv, data: hexData }] } : { iv, data };
        }
      }
    } catch { /* not JSON: continue */ }
  }

  const fmt = String(outputFormat || '').toLowerCase();
  if (fmt === 'ciphertext') {
    if (!fieldIv) throw new Error('"Ciphertext only" input has no IV: put the IV in the IV field');
    return { iv: fieldIv, data: Uint8Array.from(text, c => c.charCodeAt(0) & 0xff) };
  }
  if (fmt === 'raw' || fmt === 'bytes') {
    const bytes = Uint8Array.from(text, c => c.charCodeAt(0) & 0xff);
    if (fieldIv) {
      // aes_encrypt raw output starts with the IV; drop it when it matches the IV field.
      const prefixed = bytes.length > ivLen && fieldIv.every((b, i) => bytes[i] === b);
      return { iv: fieldIv, data: prefixed ? bytes.slice(ivLen) : bytes };
    }
    if (bytes.length <= ivLen) throw new Error(`Raw input is too short: expected ${ivLen} IV bytes followed by the ciphertext`);
    return { iv: bytes.slice(0, ivLen), data: bytes.slice(ivLen) };
  }

  const colon = text.indexOf(':');
  if (colon >= 0) {
    const ivPart = text.slice(0, colon);
    const dataPart = text.slice(colon + 1);
    for (const f of blobFormats(fmt)) {
      const iv = decodeBlobAs(ivPart, f);
      if (!iv || iv.length !== ivLen) continue;
      const data = decodeBlobAs(dataPart, f);
      if (!data) continue;
      if (fieldIv && (fieldIv.length !== iv.length || fieldIv.some((b, i) => b !== iv[i]))) {
        throw new Error('The IV field differs from the IV embedded in the input ("iv:ciphertext"); clear the IV field or fix it');
      }
      return { iv, data };
    }
    throw new Error(`Could not read "iv:ciphertext": the part before ":" must be a ${ivLen}-byte IV and both parts must be hex or base64`);
  }

  if (!fieldIv) {
    // No IV field: a hex / Base64 blob is read as IV || ciphertext (|| tag) - the
    // "nonce first" layout most tools write (and what Raw bytes output is).
    const alts = [];
    for (const f of blobFormats(fmt)) {
      const b = decodeBlobAs(text, f);
      if (b && b.length > ivLen) alts.push({ iv: b.slice(0, ivLen), data: b.slice(ivLen) });
    }
    if (alts.length > 1 && isAutoBlobFormat(fmt)) return { ...alts[0], alts };
    if (alts.length) return alts[0];
    throw new Error('IV is required for AES decryption: fill the IV field, or pass "iv:ciphertext" or the IV followed by the ciphertext (hex or Base64)');
  }
  const alts = [];
  for (const f of blobFormats(fmt)) {
    const data = decodeBlobAs(text, f);
    if (!data) continue;
    if (!isAutoBlobFormat(fmt)) return { iv: fieldIv, data };
    alts.push({ iv: fieldIv, data });
  }
  if (alts.length > 1) return { ...alts[0], alts };
  if (alts.length) return alts[0];
  throw new Error('Ciphertext is neither hex nor base64');
}

// WebCrypto has no AES-192 in some browsers (Chrome): 24-byte keys run on
// @noble/ciphers (same results; GCM tags under 16 bytes need a 12-byte IV).
const GCM_FAIL = 'authentication failed - wrong key, IV (nonce), tag, tag size, associated data or layout';
const CBC_FAIL = 'bad padding - wrong key or IV, or the data is not AES-CBC';
const WEBCRYPTO_TAGS = [4, 8, 12, 13, 14, 15, 16];

export async function aesCore(operation, mode, keyBytes, iv, data, { aad, tagBytes = 16 } = {}) {
  if (keyBytes.length === 24) {
    const { cbc, ctr, gcm } = await import('@noble/ciphers/aes.js');
    if (mode === 'CBC') {
      if (operation === 'encrypt') return cbc(keyBytes, iv).encrypt(data);
      try { return cbc(keyBytes, iv).decrypt(data); } catch { throw new Error(CBC_FAIL); }
    }
    if (mode === 'CTR') return ctr(keyBytes, iv).encrypt(data);
    if (tagBytes === 16) {
      if (operation === 'encrypt') return gcm(keyBytes, iv, aad).encrypt(data);
      try { return gcm(keyBytes, iv, aad).decrypt(data); } catch { throw new Error(GCM_FAIL); }
    }
    if (iv.length !== 12) throw new Error('AES-192 GCM with a tag under 16 bytes needs a 12-byte IV');
    if (data.length < tagBytes) throw new Error(GCM_FAIL);
    const ct = data.subarray(0, data.length - tagBytes);
    const tag = data.subarray(data.length - tagBytes);
    const j1 = new Uint8Array(16); j1.set(iv); j1[15] = 2;
    const pt = ctr(keyBytes, j1).decrypt(ct);
    const full = gcm(keyBytes, iv, aad).encrypt(pt);
    const want = full.subarray(full.length - 16, full.length - 16 + tagBytes);
    if (want.some((b, i) => b !== tag[i])) throw new Error(GCM_FAIL);
    return pt;
  }
  const name = `AES-${mode}`;
  const key = await crypto.subtle.importKey('raw', keyBytes, { name }, false, [operation]);
  const p = { name, iv };
  if (mode === 'CTR') { p.counter = iv; p.length = 64; }
  if (mode === 'GCM') { p.tagLength = tagBytes * 8; if (aad) p.additionalData = aad; }
  try {
    return new Uint8Array(operation === 'encrypt' ? await crypto.subtle.encrypt(p, key, data) : await crypto.subtle.decrypt(p, key, data));
  } catch (e) {
    if (operation === 'decrypt' && mode === 'GCM') throw new Error(GCM_FAIL);
    if (operation === 'decrypt' && mode === 'CBC') throw new Error(CBC_FAIL);
    throw new Error(e && e.message ? e.message : `${name} ${operation} failed`);
  }
}

// Ciphertext blob for an explicit AEAD layout: bytes, or text read per the
// Ciphertext format ('text' / 'auto': the hex and Base64 readings long enough
// for the layout, tried in that order by the tag check).
function aeadBlobReadings(input, outputFormat, minLen) {
  if (input instanceof Uint8Array) return [input];
  const fmt = String(outputFormat || '').toLowerCase();
  const s = String(input ?? '');
  if (/^(raw|bytes|ciphertext)$/.test(fmt)) return [Uint8Array.from(s, (c) => c.charCodeAt(0) & 0xff)];
  const t = s.trim();
  if (!t) throw new Error('No ciphertext in the input');
  if (fmt === 'hex' || fmt === 'base64') {
    const b = decodeBlobAs(t, fmt);
    if (!b) throw new Error(`the input is not ${fmt === 'hex' ? 'hex' : 'Base64'} (Ciphertext format is ${fmt === 'hex' ? 'Hex' : 'Base64'})`);
    return [b];
  }
  const rs = ['hex', 'base64'].map((f) => decodeBlobAs(t, f)).filter((b) => b && b.length >= minLen);
  if (!rs.length) throw new Error(`Ciphertext is neither hex nor Base64 of at least ${minLen} bytes (needed for the layout)`);
  return rs;
}

const KDF_LENGTHS = [16, 24, 32];

// Unified AES operation
//   kdfLength   derived key bytes ('auto' = 32 for GCM, 16 otherwise; 16 / 24 / 32)
//   hkdfInfo    HKDF info string (default 'aes-encryption')
//   layout      GCM decrypt input layout ('auto' = iv:ciphertext / IV field / IV first; see aeadLayout.js)
//   nonceSize   GCM IV bytes (default 12); tagSize GCM tag bytes (default 16)
//   tag / tagFormat  a separate GCM tag (the input then carries none)
export async function aesTransform(input, params = {}) {
  const {
    key,
    keyFormat = 'auto',
    keyDerivation,
    salt,
    iterations: iterationsParam,
    mode: modeParam,
    operation = 'encrypt',
    iv,
    ivFormat = 'auto',
    saltFormat = 'text',
    associatedData,
    aadFormat = 'text',
    tagLength = 128,
    outputFormat = 'base64',
    plainFormat = 'text', // decrypt: plaintext as text (UTF-8), hex, base64 or bytes
    keySize,
    kdfLength,
    hkdfInfo,
    layout = 'auto',
    nonceSize: nonceSizeParam,
    tagSize: tagSizeParam,
    tag,
    tagFormat = 'hex',
  } = params;

  const mode = String(modeParam || 'GCM').toUpperCase();
  const iterations = Number(iterationsParam) > 0 ? Number(iterationsParam) : 100000;

  try {
    if (!['GCM', 'CBC', 'CTR', 'ECB'].includes(mode)) throw new Error(`Unknown mode "${modeParam}" (use GCM, CBC, CTR or ECB)`);
    const derive = keyDerivation === 'pbkdf2' || keyDerivation === 'hkdf' || keyDerivation === 'scrypt';
    // Key: read strictly; Auto takes the one reading of an AES length (16 / 24 / 32 bytes)
    let keyBytes = parseKey(key, derive
      ? { format: keyFormat, label: 'Key', alg: 'the key derivation', sizes: { min: 1 } }
      : { format: keyFormat, label: 'Key', alg: 'AES', sizes: [16, 24, 32] });
    if (!keyBytes || keyBytes.length === 0) {
      throw new Error('Key is required for AES operations');
    }

    const kl = kdfLength === undefined || kdfLength === null || kdfLength === '' || String(kdfLength) === 'auto' ? null : Number(kdfLength);
    if (kl !== null && !KDF_LENGTHS.includes(kl)) throw new Error(`Derived key length must be 16, 24 or 32 bytes; got ${kdfLength}`);
    const targetKeySize = kl || keySize || (mode === 'GCM' ? 32 : 16); // default: 256-bit for GCM, 128-bit otherwise

    // Apply key derivation if specified
    const saltIn = derive && salt ? toBytes(salt, saltFormat || 'text', 'Salt') : 'default-salt';
    if (keyDerivation === 'pbkdf2' || keyDerivation === 'hkdf') {
      const { pbkdf2, hkdf } = await import('../crypto.js');
      if (keyDerivation === 'pbkdf2') {
        keyBytes = await pbkdf2(keyBytes, saltIn, iterations, targetKeySize);
      } else {
        const info = hkdfInfo === undefined || hkdfInfo === null ? 'aes-encryption' : String(hkdfInfo);
        keyBytes = await hkdf(keyBytes, saltIn, info, targetKeySize);
      }
    } else if (keyDerivation === 'scrypt') {
      const { scrypt } = await import('@noble/hashes/scrypt.js');
      const saltBytes = typeof saltIn === 'string' ? new TextEncoder().encode(saltIn) : saltIn;
      keyBytes = scrypt(keyBytes, saltBytes, { N: 16384, r: 8, p: 1, dkLen: targetKeySize });
    }
    if (!KDF_LENGTHS.includes(keyBytes.length)) throw new Error(`Key is ${keyBytes.length} bytes; AES needs 16, 24 or 32`);

    // ECB mode is not provided by WebCrypto; use crypto-js (correct + verified, AES-192 included).
    if (mode === 'ECB') {
      return aesEcbTransform(input, keyBytes, operation, outputFormat, plainFormat);
    }

    const nonceSize = mode === 'GCM' ? boundedInt(nonceSizeParam, 12, 8, 128, 'Nonce size') : 16;
    const tagBytes = mode === 'GCM' ? boundedInt(tagSizeParam, (Number(tagLength) || 128) / 8, 4, 16, 'Tag size') : 0;
    if (mode === 'GCM' && !WEBCRYPTO_TAGS.includes(tagBytes)) throw new Error(`Tag size ${tagBytes} is not a GCM tag size (use 4, 8 or 12 to 16)`);
    const aad = mode === 'GCM' && associatedData ? toBytes(associatedData, aadFormat || 'text', 'Associated data') : undefined;
    const opts = { aad, tagBytes };

    if (operation === 'encrypt') {
      let ivBytes;
      if (iv) ivBytes = ivBytesOf(iv, ivFormat, mode, mode === 'GCM' ? nonceSize : 16);
      else ivBytes = crypto.getRandomValues(new Uint8Array(mode === 'GCM' ? nonceSize : 16));
      const plainBytes = input instanceof Uint8Array ? input : new TextEncoder().encode(String(input ?? ''));
      const encrypted = await aesCore('encrypt', mode, keyBytes, ivBytes, plainBytes, opts);

      // Return formatted result
      if (outputFormat === 'object') {
        return {
          data: formatOutput(encrypted, 'base64'),
          iv: formatOutput(ivBytes, 'base64'),
          mode: mode,
          keySize: keyBytes.length * 8
        };
      }
      if (outputFormat === 'ciphertext') {
        // Ciphertext only (raw bytes, no IV): decrypting needs the IV field.
        return Array.from(encrypted, b => String.fromCharCode(b)).join('');
      }
      if (outputFormat === 'raw' || outputFormat === 'bytes') {
        // Raw: binary string of the IV bytes followed by the ciphertext (no separator).
        const all = new Uint8Array(ivBytes.length + encrypted.length);
        all.set(ivBytes, 0);
        all.set(encrypted, ivBytes.length);
        return Array.from(all, b => String.fromCharCode(b)).join('');
      }
      const encFmt = outputFormat === 'hex' ? 'hex' : 'base64';
      // Combined format: iv:data
      return formatOutput(ivBytes, encFmt) + ':' + formatOutput(encrypted, encFmt);
    }

    // Decrypt
    const L = String(layout || 'auto');
    const fieldTag = mode === 'GCM' && tag !== undefined && tag !== null && String(tag) !== '' ? tagFieldBytes(tag, tagFormat, tagBytes, 'AES-GCM') : null;
    let alts;
    if (mode === 'GCM' && L !== 'auto') {
      // Explicit layout: nonce / tag positions in the blob
      const fieldNonce = iv ? ivBytesOf(String(iv).trim(), ivFormat, mode, nonceSize) : null;
      const minLen = (L.startsWith('nonce') ? nonceSize : 0) + (fieldTag ? 0 : tagBytes);
      alts = aeadBlobReadings(input, outputFormat, minLen).map((b) => {
        const p = splitAead(b, L, { nonceSize, tagSize: tagBytes, fieldNonce, fieldTag, alg: 'AES-GCM' });
        return { iv: p.nonce, data: ctTag(p.ct, p.tag) };
      });
    } else {
      // Decrypt: IV from the IV field or embedded in the input ("iv:data").
      const parsed = parseAesDecryptInput(input, iv, mode, outputFormat, ivFormat, nonceSize);
      alts = parsed.alts || [{ iv: parsed.iv, data: parsed.data }];
      if (fieldTag) alts = alts.map((a) => ({ iv: a.iv, data: ctTag(a.data, fieldTag) }));
      // Auto-format text valid as hex and base64: readings the mode accepts
      // (CBC whole blocks, GCM room for the tag), then a trial decrypt; with
      // no check left (CTR) the first fitting reading (hex) is used.
      const okLen = (n) => (mode === 'CBC' ? n > 0 && n % 16 === 0 : mode === 'GCM' ? n >= tagBytes : true);
      if (alts.length > 1) {
        const fit = alts.filter((a) => okLen(a.data.length));
        alts = fit.length ? fit : [alts[0]];
      }
    }
    for (const a of alts) validateIvSize(mode, a.iv.length, mode === 'GCM' ? nonceSize : 16);
    if (mode === 'CBC' && alts.length === 1 && alts[0].data.length % 16) {
      throw new Error(`Ciphertext is ${alts[0].data.length} bytes - not whole 16-byte blocks (wrong Mode, layout or Ciphertext format?)`);
    }
    if (mode === 'GCM' && alts.length === 1 && alts[0].data.length < tagBytes) {
      throw new Error(`Ciphertext is ${alts[0].data.length} bytes - shorter than the ${tagBytes}-byte tag`);
    }
    const plain = alts.length > 1
      ? await pickDecryptedAsync(alts, (a) => aesCore('decrypt', mode, keyBytes, a.iv, a.data, opts))
      : await aesCore('decrypt', mode, keyBytes, alts[0].iv, alts[0].data, opts);
    return fromBytes(plain, plainFormat);
  } catch (error) {
    const why = error && error.message ? error.message : (mode === 'GCM' && operation === 'decrypt' ? GCM_FAIL : 'unknown error');
    throw new Error(`AES ${operation} failed: ${why}`);
  }
}

// Unified DES/3DES operation: ECB (default, as before) / CBC / CTR,
// PKCS#7 or no padding, through the shared block-mode code (_modes.js).
//   blockMode  ECB | CBC | CTR;  iv / ivFormat  CBC / CTR IV (8 bytes; empty = zero)
//   padding    pkcs7 | none
export async function desTransform(input, params = {}) {
  const {
    key,
    keyFormat = 'auto',
    mode = 'DES', // DES or 3DES
    operation = 'encrypt',
    outputFormat = 'base64',
    blockMode = 'ECB',
    iv,
    ivFormat = 'hex',
    padding = 'pkcs7',
  } = params;
  const is3 = mode === '3DES' || mode === 'TripleDES';
  try {
    if (key === undefined || key === null || key === '') throw new Error(`Key is required for ${is3 ? '3DES' : 'DES'} operations`);
    const fmt = operation === 'encrypt' && (outputFormat === 'auto' || !outputFormat) ? 'hex' : (outputFormat || 'hex');
    return blockCipherTransform(is3 ? tripleDes : des, operation, input, { key, keyFormat, iv, ivFormat, mode: blockMode, outputFormat: fmt, padding, strictIv: true });
  } catch (error) {
    throw new Error(`${is3 ? '3DES' : 'DES'} ${operation} failed: ${error.message}`);
  }
}

// Unified Blowfish operation (same modes / padding as DES; key 1-56 bytes).
export async function blowfishTransform(input, params = {}) {
  const {
    key,
    keyFormat = 'auto',
    operation = 'encrypt',
    outputFormat = 'base64',
    blockMode = 'ECB',
    iv,
    ivFormat = 'hex',
    padding = 'pkcs7',
  } = params;
  try {
    if (key === undefined || key === null || key === '') throw new Error('Key is required for Blowfish operations');
    const fmt = operation === 'encrypt' && (outputFormat === 'auto' || !outputFormat) ? 'hex' : (outputFormat || 'hex');
    return blockCipherTransform(blowfish, operation, input, { key, keyFormat, iv, ivFormat, mode: blockMode, outputFormat: fmt, padding, strictIv: true });
  } catch (error) {
    throw new Error(`Blowfish ${operation} failed: ${error.message}`);
  }
}

// Ciphertext bytes for a stream-cipher decrypt: hex / base64 strict, raw =
// Latin-1 bytes, 'auto' = hex when the text is hex, else Base64 (no check can
// tell the readings of a stream cipher apart).
function parseData(input, format) {
  if (input instanceof Uint8Array) return input;
  if (input === '' || input == null) return new Uint8Array(0);
  const s = String(input);
  const fmt = String(format || 'hex').toLowerCase();
  switch (fmt) {
    case 'hex': return decodeBlobAs(s, 'hex') || hexToBytesStrict(s.trim(), 'Ciphertext');
    case 'base64': return base64ToBytesStrict(s, 'Ciphertext');
    case 'auto': {
      const rs = autoReadings(s).filter((r) => r.format !== 'text');
      if (!rs.length) throw new Error('Ciphertext is neither hex nor Base64 (both readings tried); set the Ciphertext format to Raw for binary text');
      return rs[0].bytes;
    }
    default: return Uint8Array.from(s, (c) => c.charCodeAt(0) & 0xff);
  }
}

// Unified RC4 operation (byte-level, honours keyFormat/outputFormat/operation).
export async function rc4Transform(input, params = {}) {
  const {
    key,
    keyFormat = 'auto',
    operation = 'encrypt', // RC4 is symmetric
    outputFormat = 'hex'
  } = params;

  const { rc4Bytes } = await import('../cipher/rc4Encrypt.js');

  try {
    // Key: 1-256 bytes, read strictly (Auto: the one fitting reading)
    const keyBytes = parseKey(key, { format: keyFormat, label: 'Key', alg: 'RC4', sizes: { min: 1, max: 256 } });
    if (!keyBytes || keyBytes.length === 0) {
      throw new Error('Key is required for RC4 operations');
    }

    if (operation === 'decrypt') {
      const dataBytes = parseData(input, outputFormat || 'hex');
      const plain = rc4Bytes(keyBytes, dataBytes);
      return new TextDecoder().decode(plain);
    }

    const fmt = outputFormat === 'auto' || !outputFormat ? 'hex' : outputFormat;
    const dataBytes = input instanceof Uint8Array ? input : new TextEncoder().encode(String(input ?? ''));
    const cipher = rc4Bytes(keyBytes, dataBytes);
    return formatOutput(cipher, fmt);
  } catch (error) {
    throw new Error(`RC4 ${operation} failed: ${error.message}`);
  }
}

// Unified RSA operation: RSA-OAEP through the shared key loader (any key form).
export async function rsaTransform(input, params = {}) {
  const { key, operation = 'encrypt', outputFormat = 'base64', oaepHash = 'SHA-256', passphrase = '' } = params;
  const { rsa_oaep_encrypt, rsa_oaep_decrypt } = await import('../cipher/sigVariants.js');
  if (operation === 'encrypt') {
    return rsa_oaep_encrypt(input, key, oaepHash, '', 'text', outputFormat === 'hex' ? 'hex' : 'base64');
  }
  const out = await rsa_oaep_decrypt(input, key, oaepHash, '', 'auto', 'text', passphrase);
  if (/^Error: /.test(out)) throw new Error(out.slice(7));
  return out;
}

// Unified XOR cipher
export function xorTransform(input, params = {}) {
  const {
    key,
    keyFormat = 'auto',
    outputFormat = 'base64'
  } = params;
  
  try {
    if (!key) {
      throw new Error('Key is required for XOR operations');
    }
    
    const inputBytes = new TextEncoder().encode(input);
    const keyBytes = parseKey(key, { format: keyFormat });
    const result = new Uint8Array(inputBytes.length);
    
    for (let i = 0; i < inputBytes.length; i++) {
      result[i] = inputBytes[i] ^ keyBytes[i % keyBytes.length];
    }
    
    return formatOutput(result, outputFormat);
  } catch (error) {
    throw new Error(`XOR operation failed: ${error.message}`);
  }
}

// Main unified crypto function
export async function cryptoTransform(input, params = {}) {
  const { algorithm = 'AES', ...otherParams } = params;
  
  switch (algorithm.toUpperCase()) {
    case 'AES':
    case 'AES-GCM':
    case 'AES-CBC':
    case 'AES-CTR':
      return await aesTransform(input, {
        ...otherParams,
        mode: algorithm.includes('-') ? algorithm.split('-')[1] : otherParams.mode
      });
      
    case 'DES':
      return await desTransform(input, { ...otherParams, mode: 'DES' });
      
    case '3DES':
    case 'TRIPLEDES':
      return await desTransform(input, { ...otherParams, mode: '3DES' });
      
    case 'BLOWFISH':
      return await blowfishTransform(input, otherParams);
      
    case 'RC4':
      return await rc4Transform(input, otherParams);
      
    case 'RSA':
      return await rsaTransform(input, otherParams);
      
    case 'XOR':
      return xorTransform(input, otherParams);
      
    default:
      throw new Error(`Unsupported algorithm: ${algorithm}`);
  }
}