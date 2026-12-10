// Incremental hashing of large byte inputs: feeds the hash in 1 MiB chunks and
// yields to the browser between chunks, so a 50 MB file does not freeze the tab
// and the run can be cancelled. Results equal the catalogue ops (lowercase hex).
import { sha1, md5, ripemd160 } from '@noble/hashes/legacy.js';
import { sha224, sha256, sha384, sha512, sha512_224, sha512_256 } from '@noble/hashes/sha2.js';
import { sha3_224, sha3_256, sha3_384, sha3_512, keccak_224, keccak_256, keccak_384, keccak_512 } from '@noble/hashes/sha3.js';
import { blake2b, blake2s } from '@noble/hashes/blake2.js';
import { blake3 } from '@noble/hashes/blake3.js';

export const CHUNK = 1024 * 1024;
export const LARGE_INPUT = 4 * 1024 * 1024; // use the chunked path above this size

const hex = (u) => Array.from(u, (b) => b.toString(16).padStart(2, '0')).join('');
const intOr = (v, d) => { const n = parseInt(v, 10); return Number.isFinite(n) && n > 0 ? n : d; };

async function feed(h, bytes, ctx) {
  for (let i = 0; i < bytes.length; i += CHUNK) {
    h.update(bytes.subarray(i, i + CHUNK));
    if (ctx && ctx.tick) await ctx.tick(i + CHUNK, bytes.length);
  }
  return hex(h.digest());
}

function crcLike(step, init, fin) {
  return async (bytes, _p, ctx) => {
    let st = init;
    for (let i = 0; i < bytes.length; i += CHUNK) {
      st = step(st, bytes.subarray(i, i + CHUNK));
      if (ctx && ctx.tick) await ctx.tick(i + CHUNK, bytes.length);
    }
    return fin(st);
  };
}

const CRC32_T = new Uint32Array(256);
for (let i = 0; i < 256; i++) { let c = i; for (let j = 0; j < 8; j++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1; CRC32_T[i] = c >>> 0; }

const mk = (factory) => (bytes, _p, ctx) => feed(factory(), bytes, ctx);

/** op id -> async (bytes, params, { tick }) => hex string */
export const CHUNKED_HASH = {
  md5: mk(() => md5.create()),
  sha1: mk(() => sha1.create()),
  sha224: mk(() => sha224.create()),
  sha256: mk(() => sha256.create()),
  sha384: mk(() => sha384.create()),
  sha512: mk(() => sha512.create()),
  sha512_224: mk(() => sha512_224.create()),
  sha512_256: mk(() => sha512_256.create()),
  sha3_224: mk(() => sha3_224.create()),
  sha3_256: mk(() => sha3_256.create()),
  sha3_384: mk(() => sha3_384.create()),
  sha3_512: mk(() => sha3_512.create()),
  keccak_224: mk(() => keccak_224.create()),
  keccak_256: mk(() => keccak_256.create()),
  keccak_384: mk(() => keccak_384.create()),
  keccak_512: mk(() => keccak_512.create()),
  ripemd160: mk(() => ripemd160.create()),
  blake2b: (b, p, ctx) => feed(blake2b.create({ dkLen: Math.min(Math.max(intOr(p.outputLength, 64), 1), 64) }), b, ctx),
  blake2s: (b, p, ctx) => feed(blake2s.create({ dkLen: Math.min(Math.max(intOr(p.outputLength, 32), 1), 32) }), b, ctx),
  blake3: (b, p, ctx) => feed(blake3.create({ dkLen: intOr(p.outputLength, 32) }), b, ctx),
  crc32: crcLike((c, chunk) => { for (const x of chunk) c = CRC32_T[(c ^ x) & 0xff] ^ (c >>> 8); return c; }, 0xffffffff, (c) => ((c ^ 0xffffffff) >>> 0).toString(16).padStart(8, '0')),
  adler32: crcLike((st, chunk) => { let [a, s] = st; for (const x of chunk) { a = (a + x) % 65521; s = (s + a) % 65521; } return [a, s]; }, [1, 0], ([a, s]) => (((s << 16) | a) >>> 0).toString(16).padStart(8, '0')),
};
