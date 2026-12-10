/**
 * "Survives recompression": a small payload that survives a platform re-encoding the image as JPEG.
 *
 * Carrier: the quantisation index of the lowest-frequency (DC) DCT coefficient of every 8x8 luma block,
 * i.e. the block mean (DC = 8 x mean). Dither modulation (QIM): bit b moves the block mean to the nearest
 * point of the lattice step * (Z + b / 2) + dither, with a keyed dither per block; the step is tied to the
 * declared lowest JPEG quality (profile). The change is the same integer added to R, G and B (luma moves
 * exactly, chroma does not; grey stays grey), spread over the 64 pixels to 1/64 of a level and kept
 * inside 0..255.
 * Coding: payload -> Reed-Solomon (rate 1/2 codewords, byte-interleaved) -> each coded bit repeated over
 * r blocks along a keyed path (soft combining of cos(2 pi phase) at extraction), plus a 32-bit header
 * (profile, length, CRC-16) repeated over its own blocks at the largest step. Extraction needs only the
 * (re-encoded) image and the password; the block grid must be the original one (no crop; a rescale must
 * be undone, i.e. the image brought back to its original size).
 */
import { rsEncode, rsDecode } from './reedSolomon.js';
import { deriveKey, keyedPermutation, keyedRng, crc16 } from './stcKey.js';

export const ROBUST_LABEL = 'robust_jpeg';
export const ROBUST_VERSION = 1;
export const DAMAGED = 'Data damaged, wrong password or wrong technique';
/** Profiles: lowest JPEG quality the payload is meant to survive -> QIM step (luma levels) and minimum repetition. */
export const ROBUST_PROFILES = {
  1: { label: 'strong', minQuality: 60, step: 6, minRep: 9 },
  2: { label: 'more capacity', minQuality: 60, step: 5, minRep: 7 },
  3: { label: 'legacy strong (not offered)', minQuality: 60, step: 8, minRep: 15 },
};
export const DEFAULT_PROFILE = 1;
const HEADER_STEP = 8, HEADER_BITS = 32;

const blocksOf = (w, h) => ({ bx: Math.floor(w / 8), by: Math.floor(h / 8) });

/** Mean luma of every 8x8 block (JFIF weights). */
function blockMeans(img) {
  const { data: d, width: w, height: h } = img, { bx, by } = blocksOf(w, h), out = new Float64Array(bx * by);
  for (let b = 0; b < bx * by; b++) {
    const x0 = (b % bx) * 8, y0 = Math.floor(b / bx) * 8; let s = 0;
    for (let y = 0; y < 8; y++) { let o = ((y0 + y) * w + x0) * 4; for (let x = 0; x < 8; x++, o += 4) s += 0.299 * d[o] + 0.587 * d[o + 1] + 0.114 * d[o + 2]; }
    out[b] = s / 64;
  }
  return out;
}

/** Layout for n blocks: header block count and the keyed path; null when the image is too small. */
function layout(nBlocks, key) {
  const hr = Math.min(Math.floor(nBlocks / 4 / HEADER_BITS), Math.max(11, Math.floor(nBlocks / 8 / HEADER_BITS)));
  if (hr < 7) return null;
  const perm = keyedPermutation(key, nBlocks);
  const rng = keyedRng(key, 16), dither = new Float64Array(nBlocks);
  for (let i = 0; i < nBlocks; i++) dither[i] = rng() / 4294967296; // fraction of the step, per block
  return { hr, hb: hr * HEADER_BITS, perm, dither };
}

/** RS layout for L data bytes: codewords of k <= 127 data bytes with nsym = k (rate 1/2, even, >= 8). */
function rsPlan(L) {
  const nCw = Math.max(1, Math.ceil(L / 127)), plan = [];
  for (let i = 0; i < nCw; i++) { const k = Math.floor(((i + 1) * L) / nCw) - Math.floor((i * L) / nCw); plan.push({ k, nsym: Math.max(8, k + (k & 1)) }); }
  return plan;
}
const codedBytes = (L) => rsPlan(L).reduce((a, c) => a + c.k + c.nsym, 0);

// compact form of the "STGC1:<crc hex>:" frame used by Embed: flag byte + 4-byte CRC (saves 11 bytes)
const enc = new TextEncoder(), dec = new TextDecoder();
function packPayload(str) {
  const m = /^STGC1:([0-9a-f]{8}):/.exec(str);
  if (m) { const body = enc.encode(str.slice(15)), o = new Uint8Array(5 + body.length); o[0] = 1; const c = parseInt(m[1], 16); o[1] = c >>> 24; o[2] = (c >>> 16) & 255; o[3] = (c >>> 8) & 255; o[4] = c & 255; o.set(body, 5); return o; }
  const body = enc.encode(str), o = new Uint8Array(1 + body.length); o[0] = 0; o.set(body, 1); return o;
}
function unpackPayload(b) {
  if (b[0] === 1 && b.length >= 5) { const c = ((b[1] << 24) | (b[2] << 16) | (b[3] << 8) | b[4]) >>> 0; return `STGC1:${c.toString(16).padStart(8, '0')}:${dec.decode(b.subarray(5))}`; }
  if (b[0] === 0) return dec.decode(b.subarray(1));
  throw new Error(DAMAGED);
}

function headerBits(profile, L) {
  const v = ((profile & 15) << 12) | (L & 0xfff);
  const c = crc16(new Uint8Array([ROBUST_VERSION, v >> 8, v & 255]));
  const word = ((v << 16) | c) >>> 0, bits = new Uint8Array(HEADER_BITS);
  for (let i = 0; i < HEADER_BITS; i++) bits[i] = (word >>> (31 - i)) & 1;
  return bits;
}

/** Max payload in bytes of packed data (before the compact frame is removed) for an image and profile. */
export function robustCapacityBytes(width, height, profile = DEFAULT_PROFILE) {
  const P = ROBUST_PROFILES[profile]; const { bx, by } = blocksOf(width, height); const n = bx * by;
  const hr = Math.min(Math.floor(n / 4 / HEADER_BITS), Math.max(11, Math.floor(n / 8 / HEADER_BITS)));
  if (hr < 7) return 0;
  const avail = n - hr * HEADER_BITS;
  let L = 0; while (L < 4095 && 8 * codedBytes(L + 1) * P.minRep <= avail) L++;
  return L;
}
/** Capacity in bytes of the Embed-mode string (framed text): packed capacity + the 10 bytes the compact frame saves. */
export function robustCapacity(img, profile = DEFAULT_PROFILE) {
  const L = robustCapacityBytes(img.width, img.height, profile);
  return { bytes: L > 5 ? L + 10 : 0, packed: L, blocks: blocksOf(img.width, img.height).bx * blocksOf(img.width, img.height).by };
}

/** Move block means to the lattice points of the bits. */
function applyMeans(out, w, bx, block, target, means) {
  const x0 = (block % bx) * 8, y0 = Math.floor(block / bx) * 8;
  let S = Math.round((target - means[block]) * 64);
  if (!S) return;
  const sgn = S > 0 ? 1 : -1; S = Math.abs(S);
  // room per pixel (same change on R, G, B), water-filling: equal share, the remainder to pixels with room
  const room = new Int32Array(64);
  for (let i = 0; i < 64; i++) { const o = ((y0 + (i >> 3)) * w + x0 + (i & 7)) * 4; const r = out[o], g = out[o + 1], b = out[o + 2]; room[i] = sgn > 0 ? 255 - Math.max(r, g, b) : Math.min(r, g, b); }
  const add = new Int32Array(64);
  for (let pass = 0; pass < 8 && S > 0; pass++) {
    let free = 0; for (let i = 0; i < 64; i++) if (room[i] > add[i]) free++;
    if (!free) break;
    const share = Math.max(1, Math.floor(S / free));
    for (let i = 0; i < 64 && S > 0; i++) { const c = Math.min(share, room[i] - add[i], S); if (c > 0) { add[i] += c; S -= c; } }
  }
  for (let i = 0; i < 64; i++) if (add[i]) { const o = ((y0 + (i >> 3)) * w + x0 + (i & 7)) * 4; for (let ch = 0; ch < 3; ch++) out[o + ch] += sgn * add[i]; }
}

const latticeTarget = (m, step, dith, bit) => { const off = (dith + bit / 2) * step; return off + step * Math.round((m - off) / step); };

/** Embed -> RGBA. opts: { password, profile } */
export function robustEmbed(img, message, opts = {}) {
  const profile = ROBUST_PROFILES[opts.profile] ? +opts.profile : DEFAULT_PROFILE, P = ROBUST_PROFILES[profile];
  const { width: w, height: h } = img, { bx, by } = blocksOf(w, h), n = bx * by;
  const key = deriveKey(opts.password, ROBUST_LABEL);
  const lay = layout(n, key);
  if (!lay) throw new Error('image too small for the recompression-proof mode (needs about 300 x 300 pixels)');
  const data = packPayload(String(message)), L = data.length;
  const cap = robustCapacityBytes(w, h, profile);
  if (L > cap) throw new Error(`payload too large for the recompression-proof mode: ${Math.max(0, L - 5)} bytes, at most ${Math.max(0, cap - 5)} on this image`);
  // RS codewords, byte-interleaved
  const plan = rsPlan(L), cws = []; let o = 0;
  for (const c of plan) { cws.push(rsEncode(data.subarray(o, o + c.k), c.nsym)); o += c.k; }
  const coded = interleave(cws), Nb = coded.length * 8;
  const r = Math.floor((n - lay.hb) / Nb);
  const out = new Uint8ClampedArray(img.data);
  const means = blockMeans(img);
  const hbits = headerBits(profile, L);
  for (let i = 0; i < lay.hb; i++) { const b = lay.perm[i]; applyMeans(out, w, bx, b, latticeTarget(means[b], HEADER_STEP, lay.dither[b], hbits[i % HEADER_BITS]), means); }
  for (let j = 0; j < r; j++) for (let i = 0; i < Nb; i++) {
    const b = lay.perm[lay.hb + j * Nb + i], bit = (coded[i >> 3] >> (7 - (i & 7))) & 1;
    applyMeans(out, w, bx, b, latticeTarget(means[b], P.step, lay.dither[b], bit), means);
  }
  return out;
}

function interleave(cws) {
  const total = cws.reduce((a, c) => a + c.length, 0), out = new Uint8Array(total), maxLen = Math.max(...cws.map((c) => c.length));
  let o = 0; for (let i = 0; i < maxLen; i++) for (const c of cws) if (i < c.length) out[o++] = c[i];
  return out;
}
function deinterleave(buf, plan) {
  const cws = plan.map((c) => new Uint8Array(c.k + c.nsym)), maxLen = Math.max(...cws.map((c) => c.length));
  let o = 0; for (let i = 0; i < maxLen; i++) for (const c of cws) if (i < c.length) c[i] = buf[o++];
  return cws;
}

const soft = (m, step, dith) => Math.cos(2 * Math.PI * (m / step - dith)); // +1: bit 0, -1: bit 1

/** Extract -> string; throws DAMAGED when the header or the payload does not verify. opts: { password } */
export function robustExtract(img, opts = {}) {
  const { width: w, height: h } = img, { bx, by } = blocksOf(w, h), n = bx * by;
  const key = deriveKey(opts.password, ROBUST_LABEL);
  const lay = layout(n, key);
  if (!lay) throw new Error(DAMAGED);
  const means = blockMeans(img);
  // header
  const hs = new Float64Array(HEADER_BITS);
  for (let i = 0; i < lay.hb; i++) { const b = lay.perm[i]; hs[i % HEADER_BITS] += soft(means[b], HEADER_STEP, lay.dither[b]); }
  let word = 0; for (let i = 0; i < HEADER_BITS; i++) word = ((word << 1) | (hs[i] < 0 ? 1 : 0)) >>> 0;
  const v = word >>> 16, profile = v >>> 12, L = v & 0xfff;
  if (crc16(new Uint8Array([ROBUST_VERSION, v >> 8, v & 255])) !== (word & 0xffff) || !ROBUST_PROFILES[profile] || !L) throw new Error(DAMAGED);
  const P = ROBUST_PROFILES[profile], plan = rsPlan(L), Nb = codedBytes(L) * 8, r = Math.floor((n - lay.hb) / Nb);
  if (r < 1) throw new Error(DAMAGED);
  const S = new Float64Array(Nb);
  for (let j = 0; j < r; j++) for (let i = 0; i < Nb; i++) { const b = lay.perm[lay.hb + j * Nb + i]; S[i] += soft(means[b], P.step, lay.dither[b]); }
  const buf = new Uint8Array(Nb / 8), rel = new Float64Array(Nb / 8).fill(Infinity);
  for (let i = 0; i < Nb; i++) { if (S[i] < 0) buf[i >> 3] |= 1 << (7 - (i & 7)); rel[i >> 3] = Math.min(rel[i >> 3], Math.abs(S[i])); }
  // byte reliabilities follow the interleaving
  const relCw = deinterleaveF(rel, plan), cws = deinterleave(buf, plan);
  const outBytes = new Uint8Array(L); let o = 0;
  for (let c = 0; c < plan.length; c++) {
    const { k, nsym } = plan[c];
    let res = rsDecode(cws[c], nsym);
    if (!res) { // errors and erasures: erase the least reliable bytes
      const order = Array.from(relCw[c].keys()).sort((a, b) => relCw[c][a] - relCw[c][b]);
      for (let e = 2; e <= nsym && !res; e += 2) res = rsDecode(cws[c], nsym, order.slice(0, e));
    }
    if (!res) throw new Error(DAMAGED);
    outBytes.set(res.data, o); o += k;
  }
  const str = unpackPayload(outBytes);
  return str;
}
function deinterleaveF(rel, plan) {
  const cws = plan.map((c) => new Float64Array(c.k + c.nsym)), maxLen = Math.max(...cws.map((c) => c.length));
  let o = 0; for (let i = 0; i < maxLen; i++) for (const c of cws) if (i < c.length) c[i] = rel[o++];
  return cws;
}

// The measured survival envelope (shown in the UI) lives in experimentalInfo.js (no code, main-chunk safe).
export { ROBUST_ENVELOPE } from './experimentalInfo.js';
