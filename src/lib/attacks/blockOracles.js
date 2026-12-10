// Block-cipher misuse toolkit: ECB detection, CBC bit-flipping, and a
// self-contained CBC padding-oracle demonstration. Pentester-facing.

import { ecb } from '@noble/ciphers/aes.js';
import { bytesToHex, hexToBytes, utf8ToBytes } from './hashCore.js';
import { sizedFieldBytes } from '../crypto/paramBytes.js';

const BLOCK = 16;

function xorBytes(a, b) {
  const out = new Uint8Array(a.length);
  for (let i = 0; i < a.length; i++) out[i] = a[i] ^ b[i];
  return out;
}

function parseBytes(value, fmt) {
  const s = String(value == null ? '' : value);
  if ((fmt || 'text') === 'hex') return hexToBytes(s);
  return utf8ToBytes(s);
}

// ---------------------------------------------------------------------------
// ECB detector: repeated 16-byte blocks give ECB away (identical plaintext
// blocks map to identical ciphertext blocks under a fixed key).
// ---------------------------------------------------------------------------
export function ecbDetect(input, blockSize) {
  const bs = parseInt(blockSize, 10) || BLOCK;
  const ct = hexToBytes(input);
  if (ct.length === 0) throw new Error('provide ciphertext as hex');
  if (ct.length % bs !== 0) {
    // still analyze, but warn
  }
  const nBlocks = Math.floor(ct.length / bs);
  const seen = new Map();
  let dupBlocks = 0;
  const repeats = [];
  for (let i = 0; i < nBlocks; i++) {
    const blk = bytesToHex(ct.subarray(i * bs, i * bs + bs));
    if (seen.has(blk)) {
      dupBlocks++;
      repeats.push({ block: blk, first: seen.get(blk), at: i });
    } else {
      seen.set(blk, i);
    }
  }
  const uniqueCount = seen.size;
  const likelyEcb = dupBlocks > 0;

  const lines = [];
  lines.push('=== ECB Mode Detector ===');
  lines.push('');
  lines.push(`Ciphertext      : ${ct.length} bytes`);
  lines.push(`Block size      : ${bs} bytes`);
  lines.push(`Total blocks    : ${nBlocks}${ct.length % bs ? ' (+ ' + (ct.length % bs) + ' trailing bytes)' : ''}`);
  lines.push(`Unique blocks   : ${uniqueCount}`);
  lines.push(`Repeated blocks : ${dupBlocks}`);
  lines.push('');
  if (likelyEcb) {
    lines.push('VERDICT: likely ECB mode (identical plaintext blocks produce identical ciphertext blocks).');
    lines.push('');
    lines.push('Repeated blocks:');
    for (const r of repeats.slice(0, 20)) {
      lines.push(`  block #${r.at} == block #${r.first} : ${r.block}`);
    }
    if (repeats.length > 20) lines.push(`  ... and ${repeats.length - 20} more`);
  } else {
    lines.push('VERDICT: no repeated blocks found - not detectable as ECB from this sample.');
    lines.push('(A CBC/CTR/random stream will almost never repeat a full block.)');
  }
  return lines.join('\n');
}

// ---------------------------------------------------------------------------
// CBC bit-flipping calculator.
// CBC decryption: P_i = D_k(C_i) XOR C_{i-1}. An attacker who controls the
// prior block C_{i-1} (or the IV, for the first block) can set:
//   C'_{i-1} = C_{i-1} XOR knownPlaintext XOR desiredPlaintext
// so that the target block decrypts to desiredPlaintext. The prior block's own
// plaintext is destroyed - a known, accepted trade-off.
//
// input      : known plaintext of the TARGET block (what it decrypts to now)
// desiredText: the plaintext you want the target block to decrypt to
// priorBlock : the prior ciphertext block / IV, in hex
// ---------------------------------------------------------------------------
export function cbcBitflip(input, desiredText, priorBlock, textFormat) {
  const known = parseBytes(input, textFormat);
  const desired = parseBytes(desiredText, textFormat);
  const prior = hexToBytes(priorBlock);
  if (known.length !== desired.length) {
    throw new Error(`known plaintext (${known.length}B) and desired plaintext (${desired.length}B) must be the same length`);
  }
  if (known.length > prior.length) {
    throw new Error(`plaintext (${known.length}B) longer than the prior block / IV (${prior.length}B)`);
  }
  const modified = Uint8Array.from(prior);
  const flips = [];
  for (let i = 0; i < known.length; i++) {
    const nb = prior[i] ^ known[i] ^ desired[i];
    if (nb !== prior[i]) flips.push({ i, from: prior[i], to: nb });
    modified[i] = nb;
  }

  const lines = [];
  lines.push('=== CBC Bit-Flip Calculator ===');
  lines.push('');
  lines.push(`Known plaintext   : ${bytesToHex(known)}`);
  lines.push(`Desired plaintext : ${bytesToHex(desired)}`);
  lines.push(`Original prior/IV : ${bytesToHex(prior)}`);
  lines.push('');
  lines.push(`Modified prior/IV : ${bytesToHex(modified)}`);
  lines.push('');
  lines.push(`Bytes changed     : ${flips.length}`);
  for (const f of flips.slice(0, 32)) {
    lines.push(`  offset ${String(f.i).padStart(2)} : ${f.from.toString(16).padStart(2, '0')} -> ${f.to.toString(16).padStart(2, '0')}`);
  }
  lines.push('');
  lines.push('Replace the prior ciphertext block (or IV for block 0) with "Modified prior/IV".');
  lines.push('The target block will then decrypt to the desired plaintext; the prior block becomes garbage.');
  return lines.join('\n');
}

// ---------------------------------------------------------------------------
// CBC padding-oracle attack, fully simulated (the oracle is a local AES-CBC
// decrypt + PKCS#7 validity check using a key we hold). We encrypt the input,
// then recover it using ONLY the boolean oracle, byte by byte - the real
// attack, not a shortcut decrypt.
// ---------------------------------------------------------------------------
function pkcs7Valid(block) {
  const p = block[block.length - 1];
  if (p < 1 || p > block.length) return false;
  for (let i = block.length - p; i < block.length; i++) if (block[i] !== p) return false;
  return true;
}

function pkcs7Pad(data) {
  const p = BLOCK - (data.length % BLOCK);
  const out = new Uint8Array(data.length + p);
  out.set(data);
  out.fill(p, data.length);
  return out;
}

// keyFormat: 'auto' (default: AES-length hex, else passphrase), 'text'
// (passphrase), or hex / base64 / file = the key bytes (16, 24 or 32).
function deriveKey(keyInput, keyFormat = 'auto') {
  const s = String(keyInput || '').trim();
  if (!s) return hexToBytes('000102030405060708090a0b0c0d0e0f'); // fixed demo key
  const f = String(keyFormat || 'auto').toLowerCase();
  if (f === 'text') return passphraseKey(String(keyInput));
  if (f !== 'auto') return sizedFieldBytes(keyInput, f, 'Key', 'AES', [16, 24, 32]);
  // hex key of a valid AES length, else treat as passphrase padded/truncated to 16
  const asHex = s.replace(/^0x/i, '');
  if (/^[0-9a-fA-F]+$/.test(asHex) && [32, 48, 64].includes(asHex.length)) return hexToBytes(asHex);
  return passphraseKey(s);
}

// passphrase: UTF-8 bytes zero-padded / truncated to 16
function passphraseKey(text) {
  const pass = utf8ToBytes(text);
  const key = new Uint8Array(16);
  key.set(pass.subarray(0, 16));
  return key;
}

export function paddingOracleSim(input, oracleKey, oracleKeyFormat = 'auto') {
  const key = deriveKey(oracleKey, oracleKeyFormat);
  // @noble's cipher instances refuse to be reused with the same key+nonce, so
  // build a fresh single-block ECB instance per call (key schedule is cheap
  // relative to the oracle loop, and inputs here are small).
  const decryptBlock = (b) => ecb(key, { disablePadding: true }).decrypt(b); // D_k(b)
  const encryptBlock = (b) => ecb(key, { disablePadding: true }).encrypt(b); // E_k(b)

  // Build the victim ciphertext: random IV + AES-CBC(PKCS7(input)).
  const plain = utf8ToBytes(input && input.length ? input : 'The quick brown fox jumps over the lazy dog!');
  const padded = pkcs7Pad(plain);
  const iv = new Uint8Array(BLOCK);
  for (let i = 0; i < BLOCK; i++) iv[i] = (i * 37 + 11) & 0xff; // deterministic IV
  const blocks = [iv];
  let prev = iv;
  for (let off = 0; off < padded.length; off += BLOCK) {
    const pblk = padded.subarray(off, off + BLOCK);
    const cblk = encryptBlock(xorBytes(pblk, prev));
    blocks.push(cblk);
    prev = cblk;
  }

  // The oracle: does CBC-decrypting [cprev, cblk] yield valid PKCS#7 padding?
  let oracleCalls = 0;
  const oracle = (cprev, cblk) => {
    oracleCalls++;
    return pkcs7Valid(xorBytes(decryptBlock(cblk), cprev));
  };

  // Recover intermediate state of cblk, then plaintext = intermediate XOR realPrev.
  const recoverBlock = (cblk, realPrev) => {
    const inter = new Uint8Array(BLOCK);
    for (let pad = 1; pad <= BLOCK; pad++) {
      const pos = BLOCK - pad;
      const cprime = new Uint8Array(BLOCK);
      for (let k = pos + 1; k < BLOCK; k++) cprime[k] = inter[k] ^ pad;
      let found = -1;
      for (let g = 0; g < 256; g++) {
        cprime[pos] = g;
        if (!oracle(cprime, cblk)) continue;
        if (pad === 1) {
          // disambiguate a false 0x01 vs e.g. 0x02 0x02: perturb the next byte
          cprime[pos - 1] = (cprime[pos - 1] ^ 0xff) >>> 0;
          const stillValid = oracle(cprime, cblk);
          cprime[pos - 1] = 0;
          if (!stillValid) continue;
        }
        found = g;
        break;
      }
      if (found < 0) throw new Error(`padding-oracle stalled at byte offset ${pos}`);
      inter[pos] = found ^ pad;
    }
    return xorBytes(inter, realPrev);
  };

  const recovered = [];
  for (let i = 1; i < blocks.length; i++) {
    recovered.push(recoverBlock(blocks[i], blocks[i - 1]));
  }
  // join + strip PKCS7
  let joined = new Uint8Array(recovered.length * BLOCK);
  recovered.forEach((b, idx) => joined.set(b, idx * BLOCK));
  const padVal = joined[joined.length - 1];
  const recoveredPlain = joined.subarray(0, joined.length - padVal);
  const recoveredText = new TextDecoder().decode(recoveredPlain);

  const fullCt = new Uint8Array(blocks.length * BLOCK);
  blocks.forEach((b, idx) => fullCt.set(b, idx * BLOCK));

  const lines = [];
  lines.push('=== CBC Padding-Oracle (simulated) ===');
  lines.push('');
  lines.push('A local AES-CBC decrypt + PKCS#7 check stands in for a vulnerable server.');
  lines.push('Recovery below uses ONLY the boolean oracle, one byte at a time.');
  lines.push('');
  // A key the user typed is a secret and is never printed; the demo key is public.
  lines.push(`Key               : ${String(oracleKey || '').trim() ? '(given, not shown)' : `demo key ${bytesToHex(key)}`}`);
  lines.push(`IV                : ${bytesToHex(iv)}`);
  lines.push(`Ciphertext (hex)  : ${bytesToHex(fullCt)}`);
  lines.push(`Blocks            : ${blocks.length - 1} data block(s) + IV`);
  lines.push(`Oracle calls      : ${oracleCalls}`);
  lines.push('');
  lines.push(`Recovered (hex)   : ${bytesToHex(recoveredPlain)}`);
  lines.push(`Recovered (text)  : ${recoveredText}`);
  lines.push('');
  lines.push(recoveredText === new TextDecoder().decode(plain)
    ? 'SUCCESS: recovered plaintext matches the original.'
    : 'WARNING: recovered plaintext did not match (unexpected).');
  return lines.join('\n');
}
