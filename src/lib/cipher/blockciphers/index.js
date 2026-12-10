// Block cipher operations (non-AES): ECB / CBC (PKCS#7 or no padding) and CTR.
// Each primitive lives in its own file and is KAT-verified against the designers'/
// NIST/RFC published single-block test vector (see tests/blockciphers.test.mjs).

import { blockCipherTransform } from './_modes.js';
import { twofish } from './twofish.js';
import { serpent } from './serpent.js';
import { camellia } from './camellia.js';
import { cast5 } from './cast5.js';
import { idea } from './idea.js';
import { rc5 } from './rc5.js';
import { rc6 } from './rc6.js';
import { sm4 } from './sm4.js';
import { aria } from './aria.js';
import { seed } from './seed.js';
import { des, tripleDes, blowfish } from './legacy.js';

export const BLOCK_CIPHERS = {
  twofish, serpent, camellia, cast5, idea, rc5, rc6, sm4, aria, seed
};
// DES / 3DES / Blowfish (desTransform / blowfishTransform, opensslEnc legacy ciphers)
export const LEGACY_BLOCK_CIPHERS = { des, tripleDes, blowfish };

export function blockCipherEncrypt(algo, input, params = {}) {
  const cipher = BLOCK_CIPHERS[algo];
  if (!cipher) throw new Error(`Unknown block cipher: ${algo}`);
  return blockCipherTransform(cipher, 'encrypt', input, params);
}

export function blockCipherDecrypt(algo, input, params = {}) {
  const cipher = BLOCK_CIPHERS[algo];
  if (!cipher) throw new Error(`Unknown block cipher: ${algo}`);
  return blockCipherTransform(cipher, 'decrypt', input, params);
}
