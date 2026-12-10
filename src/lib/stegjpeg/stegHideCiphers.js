/**
 * Adapters from the repo's block-cipher primitives to the uniform
 * { bs, enc, dec } shape used by the steghide mcrypt-mode engine. Only
 * algorithms whose output was verified against real steghide (libmcrypt)
 * stego files are registered; see tests/stegJpeg.test.mjs and the report.
 */
import { serpent } from '../cipher/blockciphers/serpent.js';
import { cast5 } from '../cipher/blockciphers/cast5.js';
import { DESCipher, TripleDESCipher } from '../cipher/desFixed.js';
import { BlowfishCipher } from '../cipher/blowfishFixed.js';

function ctxCipher(prim, bs) {
  return (key) => {
    const ctx = prim.createKey(key);
    return { bs, enc: (x) => prim.encryptBlock(ctx, x, 0), dec: (x) => prim.decryptBlock(ctx, x, 0) };
  };
}

function be32(b, o) { return ((b[o] << 24) | (b[o + 1] << 16) | (b[o + 2] << 8) | b[o + 3]) >>> 0; }
function put32(out, o, v) { out[o] = v >>> 24; out[o + 1] = (v >>> 16) & 0xff; out[o + 2] = (v >>> 8) & 0xff; out[o + 3] = v & 0xff; }

export const CIPHER_FACTORIES = {
  serpent: ctxCipher(serpent, 16),
  'cast-128': ctxCipher(cast5, 8),
  des: (key) => { const c = new DESCipher(key); return { bs: 8, enc: (x) => Uint8Array.from(c.encryptBlock(x)), dec: (x) => Uint8Array.from(c.decryptBlock(x)) }; },
  tripledes: (key) => { const c = new TripleDESCipher(key); return { bs: 8, enc: (x) => Uint8Array.from(c.encryptBlock(x)), dec: (x) => Uint8Array.from(c.decryptBlock(x)) }; },
  blowfish: (key) => {
    const c = new BlowfishCipher(key);
    const run = (x, f) => { const [l, r] = f.call(c, be32(x, 0), be32(x, 4)); const o = new Uint8Array(8); put32(o, 0, l >>> 0); put32(o, 4, r >>> 0); return o; };
    return { bs: 8, enc: (x) => run(x, c.encryptBlock), dec: (x) => run(x, c.decryptBlock) };
  },
};
