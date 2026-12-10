// Hash length-extension attack (hash_extender style).
//
// Given H = Hash(secret || original) and len(secret || original), an attacker
// who does NOT know `secret` can compute Hash(secret || original || glue ||
// append) for arbitrary `append`, because a Merkle-Damgard digest is exactly
// the compression state after the last block. See FIPS 180-4 padding.

import { gluePadding, resumeHash, normalizeAlgo, blockSize, bytesToHex, utf8ToBytes, concatBytes } from './hashCore.js';

function urlEncodeBytes(bytes) {
  let s = '';
  for (let i = 0; i < bytes.length; i++) s += '%' + bytes[i].toString(16).padStart(2, '0');
  return s;
}

// Interpret append data: plain text by default, or hex when fmt === 'hex'.
function parseAppend(appendData, fmt) {
  const s = String(appendData == null ? '' : appendData);
  if ((fmt || 'text') === 'hex') {
    const clean = s.trim().replace(/^0x/i, '').replace(/\s+/g, '');
    if (clean.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(clean)) {
      throw new Error('append data is not valid hex');
    }
    const out = new Uint8Array(clean.length / 2);
    for (let i = 0; i < out.length; i++) out[i] = parseInt(clean.substr(i * 2, 2), 16);
    return out;
  }
  return utf8ToBytes(s);
}

/**
 * input: the known/original message bytes (the part the attacker DOES see,
 *        i.e. `original` without the secret). Shown in the report so the
 *        operator can assemble the full forged message.
 */
export function hashLengthExtension(input, knownHash, originalLength, appendData, algorithm, appendFormat) {
  const algoName = normalizeAlgo(algorithm || 'sha256');
  const knownLen = parseInt(originalLength, 10);
  if (!Number.isFinite(knownLen) || knownLen < 0) {
    throw new Error('originalLength must be a non-negative integer (bytes of secret||message)');
  }
  const cleanHash = String(knownHash || '').trim().replace(/^0x/i, '');
  const expectedHex = blockSize(algoName) === 128 ? 128 : { md5: 32, sha1: 40, sha256: 64 }[algoName];
  if (!/^[0-9a-fA-F]+$/.test(cleanHash)) throw new Error('knownHash must be hexadecimal');
  if (cleanHash.length !== expectedHex) {
    throw new Error(`knownHash length ${cleanHash.length} does not match ${algoName} (expected ${expectedHex} hex chars)`);
  }

  const append = parseAppend(appendData, appendFormat);
  const glue = gluePadding(algoName, knownLen);
  const resumeLen = knownLen + glue.length; // multiple of the block size
  const forged = resumeHash(algoName, cleanHash, resumeLen, append);

  const original = input instanceof Uint8Array ? input : utf8ToBytes(input || '');
  const appendedMessage = concatBytes(glue, append); // what to append to `original`
  const forgedFull = concatBytes(original, glue, append); // original || glue || append

  const lines = [];
  lines.push(`=== Hash Length-Extension (${algoName.toUpperCase()}) ===`);
  lines.push('');
  lines.push(`Known hash          : ${cleanHash}`);
  lines.push(`Claimed length      : ${knownLen} bytes (secret || message)`);
  lines.push(`Append data         : ${append.length} bytes`);
  lines.push('');
  lines.push(`Forged hash         : ${forged}`);
  lines.push(`  = ${algoName.toUpperCase()}(secret || message || glue-padding || append), computed without the secret.`);
  lines.push('');
  lines.push(`Glue padding        : ${glue.length} bytes`);
  lines.push(`  hex    : ${bytesToHex(glue)}`);
  lines.push(`  url    : ${urlEncodeBytes(glue)}`);
  lines.push('');
  lines.push('Append to the ORIGINAL message (glue-padding || append):');
  lines.push(`  hex    : ${bytesToHex(appendedMessage)}`);
  lines.push(`  url    : ${urlEncodeBytes(appendedMessage)}`);
  lines.push('');
  if (original.length) {
    lines.push('Full forged message (original || glue || append):');
    lines.push(`  hex    : ${bytesToHex(forgedFull)}`);
    lines.push(`  url    : ${urlEncodeBytes(forgedFull)}`);
  } else {
    lines.push('(Provide the known original message as the Input to see the full forged message assembled.)');
  }
  return lines.join('\n');
}
