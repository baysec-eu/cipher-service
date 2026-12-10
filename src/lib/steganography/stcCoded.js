/**
 * Generic coded +-1 embedding engine shared by the coded techniques (spatial pixels, JPEG DCT
 * coefficients): keyed embedding path, a small coded header, and the payload placed by ternary
 * syndrome-trellis coding (two binary STC layers, Filler et al. 2011, Sec. VI multi-layered
 * construction: the second LSB plane first, then the LSB plane with the elements already changed
 * in the second plane fixed).
 *
 * Elements are integers (pixel values or quantised coefficients) with an additive cost per element
 * for a +-1 change; cost Infinity (or >= WET) = wet (never changed). The payload-limited sender
 * picks lambda so the ternary entropy of the optimal change probabilities equals the payload, then
 * splits the payload between the layers by their entropies.
 *
 * Layout along the keyed path (forward Fisher-Yates over all n elements):
 *   path[0 .. nh)  header: 80 bits, binary STC h = 7 on the LSBs, ChaCha20-whitened
 *                  [version 4 | h-7 3 | reserved 1 | technique 8 | m2 24 | m1 24 | CRC-16 16]
 *   path[nh .. n)  payload: m2 bits in the second-LSB plane, m1 bits in the LSB plane (ChaCha20-whitened)
 * Extraction needs only the stego elements and the key.
 */
import { stcEmbed, stcExtract, lambdaForPayload, binEntropy, WET } from './stc.js';
import { keyedPermutation, keyedPermutationPrefix, keystream, keyedRng, crc16 } from './stcKey.js';

export const CODED_VERSION = 1;
export const HEADER_BITS = 80;
export const HEADER_H = 7;
export const DAMAGED = 'Data damaged, wrong password or wrong technique';

/** Header region size along the path (deterministic from n). */
export function headerSize(n) { return Math.min(n >> 1, Math.max(640, Math.min(4096, n >> 3))); }

const b1 = (v) => v & 1;                 // LSB (two's complement: -1 -> 1)
const b2 = (v) => (v >> 1) & 1;          // second LSB of floor(v / 2)
const isWet = (c) => !(c < WET);

function bitsOf(bytes, nbits) { const o = new Uint8Array(nbits); for (let i = 0; i < nbits; i++) o[i] = (bytes[i >> 3] >> (7 - (i & 7))) & 1; return o; }
function bytesOf(bits) { const o = new Uint8Array(Math.ceil(bits.length / 8)); for (let i = 0; i < bits.length; i++) if (bits[i]) o[i >> 3] |= 1 << (7 - (i & 7)); return o; }

function packHeader(techId, h, m2, m1) {
  const b = new Uint8Array(10);
  b[0] = (CODED_VERSION << 4) | ((h - 7) << 1); b[1] = techId & 255;
  b[2] = (m2 >>> 16) & 255; b[3] = (m2 >>> 8) & 255; b[4] = m2 & 255;
  b[5] = (m1 >>> 16) & 255; b[6] = (m1 >>> 8) & 255; b[7] = m1 & 255;
  const c = crc16(b.subarray(0, 8)); b[8] = c >>> 8; b[9] = c & 255;
  return b;
}
function unpackHeader(b, techId) {
  if (crc16(b.subarray(0, 8)) !== ((b[8] << 8) | b[9])) return null;
  const ver = b[0] >> 4, h = ((b[0] >> 1) & 7) + 7;
  if (ver !== CODED_VERSION || b[1] !== techId || h > 12) return null;
  return { version: ver, h, m2: (b[2] << 16) | (b[3] << 8) | b[4], m1: (b[5] << 16) | (b[6] << 8) | b[7] };
}

/** Nominal payload (bits) for these costs: 0.75 bit per usable payload element (higher rates make the
 *  two-layer code fragile next to wet elements; verified capacity confirms the real figure). */
export const NOMINAL_BPE = 0.75;
export function codedCapacityBits(costs) {
  const n = costs.length, nh = headerSize(n);
  let usable = 0; for (let i = 0; i < n; i++) if (!isWet(costs[i])) usable++;
  return Math.max(0, Math.floor((NOMINAL_BPE * usable * (n - nh)) / Math.max(1, n)) - 64);
}

/**
 * Embed `bytes` into integer elements `values` (modified copy returned).
 * opts: { key (64 bytes), techId, h = 10, lo, hi (value range), onProgress }
 * @returns {{ values: Int32Array, changes: number, distortion: number, bound: number, m2: number, m1: number }}
 */
export function codedEmbed(values, costs, bytes, opts) {
  const { key, techId } = opts, h = opts.h || 10, lo = opts.lo ?? 0, hi = opts.hi ?? 255;
  const n = values.length, nh = headerSize(n), np = n - nh, m = bytes.length * 8;
  if (n < 2 * 640) throw new Error('carrier too small for coded embedding');
  if (m > 0xffffff) throw new Error('payload too large');
  const prog = (f) => { if (opts.onProgress) opts.onProgress(f); };
  const out = Int32Array.from(values);
  const perm = keyedPermutation(key, n);
  // costs along the path; a +-1 change must stay inside [lo, hi] (elements at the range ends are wet)
  const cost = new Float32Array(n);
  for (let i = 0; i < n; i++) { const e = perm[i], v = values[e]; const c = costs[e]; cost[i] = isWet(c) || v <= lo || v >= hi ? Infinity : c; }
  // ---- payload (ternary, two layers) ----
  const pc = cost.subarray(nh);
  const { lambda, distortion: bound } = lambdaForPayload(pc, m, true);
  const p = new Float32Array(np);
  let H2 = 0;
  for (let i = 0; i < np; i++) { const c = pc[i]; if (isWet(c)) { p[i] = 0; continue; } const e = Math.exp(-lambda * c); p[i] = e / (1 + 2 * e); H2 += binEntropy(p[i]); }
  let m2 = Math.min(m, Math.round(H2)); let m1 = m - m2;
  const msg = bitsOf(xorBytes(bytes, keystream(key, 2, bytes.length)), m);
  // layer 2: second LSB; flipping it needs the one direction that changes floor(v / 2) mod 2
  const x2 = new Uint8Array(np), c2 = new Float32Array(np);
  // binary layer costs from the ternary probabilities in closed form (finite even where p underflows):
  // layer 2: log((1 - p) / p) = log(1 + e^(lambda c)); layer 1: q = p / (1 - p) -> log((1 - q) / q) = lambda c
  for (let i = 0; i < np; i++) { x2[i] = b2(out[perm[nh + i]]); const c = pc[i]; if (isWet(c)) { c2[i] = Infinity; continue; } const lc = lambda * c; c2[i] = lc > 30 ? lc : Math.log1p(Math.exp(lc)); }
  const r2 = stcEmbed(x2, c2, msg.subarray(0, m2), { h, onProgress: (f) => prog(0.1 + 0.4 * f) });
  if (!r2.ok) throw new Error('coded embedding failed (too many unusable elements for this payload)');
  const forced = new Uint8Array(np);
  for (let i = 0; i < np; i++) if (r2.y[i] !== x2[i]) {
    const e = perm[nh + i], v = out[e];
    const d = b2(v + 1) !== b2(v) ? 1 : -1; out[e] = v + d; forced[i] = 1;
  }
  // layer 1: LSB; elements changed above are fixed, others change in the direction that keeps the second LSB
  const x1 = new Uint8Array(np), c1 = new Float32Array(np);
  for (let i = 0; i < np; i++) {
    const v = out[perm[nh + i]]; x1[i] = b1(v);
    if (forced[i]) { c1[i] = Infinity; continue; }
    const c = pc[i]; c1[i] = isWet(c) ? Infinity : lambda * c;
  }
  let r1 = stcEmbed(x1, c1, msg.subarray(m2), { h, onProgress: (f) => prog(0.5 + 0.4 * f) });
  if (!r1.ok) throw new Error('coded embedding failed (too many unusable elements for this payload)');
  for (let i = 0; i < np; i++) if (r1.y[i] !== x1[i]) {
    const e = perm[nh + i], v = out[e];
    const d = b2(v + 1) === b2(v) ? 1 : -1; out[e] = v + d;
  }
  // ---- header (binary on the LSBs of path[0..nh)) ----
  const hdr = xorBytes(packHeader(techId, h, m2, m1), keystream(key, 1, 10));
  const hx = new Uint8Array(nh), hc = new Float32Array(nh);
  for (let i = 0; i < nh; i++) { hx[i] = b1(out[perm[i]]); hc[i] = cost[i]; }
  const rh = stcEmbed(hx, hc, bitsOf(hdr, HEADER_BITS), { h: HEADER_H });
  if (!rh.ok) throw new Error('coded embedding failed (header: too many unusable elements)');
  const rng = keyedRng(key, 16);
  for (let i = 0; i < nh; i++) if (rh.y[i] !== hx[i]) { const e = perm[i], v = out[e]; out[e] = v >= hi ? v - 1 : v <= lo ? v + 1 : rng() & 1 ? v + 1 : v - 1; }
  prog(0.95);
  let changes = 0, distortion = 0;
  for (let e = 0; e < n; e++) if (out[e] !== values[e]) { changes++; distortion += costs[e]; }
  return { values: out, changes, distortion, bound, m2, m1, lambda };
}

function xorBytes(a, k) { const o = new Uint8Array(a.length); for (let i = 0; i < a.length; i++) o[i] = a[i] ^ k[i]; return o; }

/** Read the header only (fast: O(header) path generation). null when it does not verify. */
export function codedHeader(values, key, techId) {
  const n = values.length; if (n < 1280) return null;
  const nh = headerSize(n), path = keyedPermutationPrefix(key, n, nh);
  const hy = new Uint8Array(nh); for (let i = 0; i < nh; i++) hy[i] = b1(values[path[i]]);
  const hb = xorBytes(bytesOf(stcExtract(hy, HEADER_BITS, { h: HEADER_H })), keystream(key, 1, 10));
  const hdr = unpackHeader(hb, techId);
  if (!hdr || hdr.m1 + hdr.m2 > n - nh || (hdr.m1 + hdr.m2) % 8) return null;
  return hdr;
}

/** Extract the payload bytes; throws DAMAGED when the header does not verify. */
export function codedExtract(values, opts) {
  const { key, techId } = opts;
  const hdr = codedHeader(values, key, techId);
  if (!hdr) throw new Error(DAMAGED);
  const n = values.length, nh = headerSize(n), np = n - nh;
  const perm = keyedPermutation(key, n);
  const y2 = new Uint8Array(np), y1 = new Uint8Array(np);
  for (let i = 0; i < np; i++) { const v = values[perm[nh + i]]; y2[i] = b2(v); y1[i] = b1(v); }
  const bits = new Uint8Array(hdr.m2 + hdr.m1);
  bits.set(stcExtract(y2, hdr.m2, { h: hdr.h }), 0);
  bits.set(stcExtract(y1, hdr.m1, { h: hdr.h }), hdr.m2);
  const bytes = bytesOf(bits);
  return { bytes: xorBytes(bytes, keystream(key, 2, bytes.length)), header: hdr };
}
