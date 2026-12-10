/**
 * "JPEG adaptive (coded)": +-1 changes of quantised DCT coefficients of an existing JPEG, placed by
 * syndrome-trellis codes (stcCoded.js) under a UERD-style cost, written back with the baseline Huffman
 * writer (no pixel-domain recompression: parse, change coefficients, re-entropy-code). Progressive
 * input is written as baseline with the same quantisation tables.
 *
 * Cost (after Guo, Ni, Su, Tang, Shi, "Using statistical image model for JPEG steganography: uniform
 * embedding revisited", IEEE TIFS 2015): block energy D_b = sum over the AC coefficients of |c| q;
 * rho(b, k) = q_k / (D_b + 0.25 * sum of D over the 8 neighbouring blocks). Zero coefficients may change
 * too, at ZERO_COST_FACTOR times the cost (fewer new non-zeros: smaller file growth, closer histogram).
 * UERD was chosen over the wavelet-based relative distortion for speed: a few operations per
 * coefficient against three decompress-and-filter passes per change.
 *
 * Elements: the 63 AC coefficients of every real luma block (and, with chroma, of every real chroma
 * block). DC is never changed. Coefficients at the 8-bit baseline limit (|c| >= 1023) are wet.
 */
import { codedEmbed, codedExtract, codedHeader, headerSize, DAMAGED } from './stcCoded.js';
import { deriveKey } from './stcKey.js';
import { decodeJpegCoefficients } from '../stegjpeg/jpegDecode.js';
import { writeBaselineJpeg } from '../stegjpeg/jpegWrite.js';

export const JPEG_LABEL = 'jpeg_stc';
export const JPEG_TECH_LUMA = 2, JPEG_TECH_COLOR = 3;
export const ZERO_COST_FACTOR = 4;
export const JPEG_NOMINAL_BPNZAC = 0.5; // nominal maximum, bits per non-zero AC coefficient
const LIMIT = 1023;

function decodeOrThrow(bytes) {
  const dec = decodeJpegCoefficients(bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes));
  if (!dec.ok) throw new Error(`not a usable JPEG: ${dec.error}`);
  if (dec.precision !== 8) throw new Error('only 8-bit JPEG is supported');
  return dec;
}

/** Components used: luma only, or all (chroma too). */
const usedComps = (dec, chroma) => (chroma ? dec.components.map((c, i) => i) : [0]);

/** Element values (AC coefficients of real blocks), their locations, and UERD-style costs. */
export function jpegElements(dec, chroma = false, withCosts = true) {
  const idx = usedComps(dec, chroma);
  let n = 0; for (const ci of idx) n += dec.components[ci].blocksW * dec.components[ci].blocksH * 63;
  const values = new Int32Array(n), where = new Uint32Array(n), compOf = new Uint8Array(n);
  const costs = withCosts ? new Float32Array(n) : null;
  let e = 0, nz = 0;
  for (const ci of idx) {
    const c = dec.components[ci], q = c.quant, bw = c.blocksW, bh = c.blocksH, pw = c.paddedBlocksW;
    let D = null;
    if (withCosts) {
      D = new Float64Array(bw * bh);
      for (let by = 0; by < bh; by++) for (let bx = 0; bx < bw; bx++) {
        const base = (by * pw + bx) * 64; let s = 0;
        for (let k = 1; k < 64; k++) { const v = c.coeffs[base + k]; s += (v < 0 ? -v : v) * q[k]; }
        D[by * bw + bx] = s;
      }
    }
    for (let by = 0; by < bh; by++) for (let bx = 0; bx < bw; bx++) {
      const base = (by * pw + bx) * 64;
      let den = 0;
      if (withCosts) {
        let nb = 0;
        for (let dy = -1; dy <= 1; dy++) for (let dx = -1; dx <= 1; dx++) { if (!dx && !dy) continue; const y = by + dy, x = bx + dx; if (y >= 0 && y < bh && x >= 0 && x < bw) nb += D[y * bw + x]; }
        den = D[by * bw + bx] + 0.25 * nb;
      }
      for (let k = 1; k < 64; k++, e++) {
        const v = c.coeffs[base + k];
        values[e] = v; where[e] = base + k; compOf[e] = ci; if (v) nz++;
        if (withCosts) {
          let r = q[k] / Math.max(den, 1e-3);
          if (v === 0) r *= ZERO_COST_FACTOR;
          costs[e] = v >= LIMIT || v <= -LIMIT ? Infinity : r;
        }
      }
    }
  }
  return { values, where, compOf, costs, n, nzac: nz };
}

const enc = new TextEncoder();
const progress = (f) => { try { if (typeof globalThis.__stegProgress === 'function') globalThis.__stegProgress(f); } catch (e) { /* ignore */ } };
const defaultH = (n) => (n <= 2.5e5 ? 10 : n <= 1e6 ? 8 : 7);

/** Nominal capacity: JPEG_NOMINAL_BPNZAC bits per non-zero AC coefficient, minus header room. */
export function jpegStcCapacity(bytes, opts = {}) {
  const dec = decodeOrThrow(bytes);
  const el = jpegElements(dec, !!opts.chroma, false);
  const nh = headerSize(el.n);
  const bits = Math.max(0, Math.floor(JPEG_NOMINAL_BPNZAC * el.nzac * (el.n - nh) / Math.max(1, el.n)) - 64);
  return { bytes: Math.floor(bits / 8), nzac: el.nzac, elements: el.n, width: dec.width, height: dec.height, components: dec.components.length, progressive: !!dec.progressive };
}

/**
 * Embed a string payload. opts: { password, h, chroma }.
 * @returns {{ jpeg: Uint8Array, changes, nzac, sizeBefore, sizeAfter, progressive, h }}
 */
export function jpegStcEmbed(bytes, message, opts = {}) {
  const src = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  const dec = decodeOrThrow(src);
  const chroma = !!opts.chroma && dec.components.length > 1;
  const el = jpegElements(dec, chroma, true);
  const payload = enc.encode(String(message));
  const cap = jpegStcCapacity(src, { chroma });
  if (payload.length > cap.bytes) throw new Error(`payload too large for JPEG adaptive (coded): ${payload.length} bytes, at most ${cap.bytes}`);
  const h = opts.h || defaultH(el.n);
  const r = codedEmbed(el.values, el.costs, payload, { key: deriveKey(opts.password, JPEG_LABEL), techId: chroma ? JPEG_TECH_COLOR : JPEG_TECH_LUMA, h, lo: -LIMIT, hi: LIMIT, onProgress: opts.onProgress || progress });
  for (let e = 0; e < el.n; e++) if (r.values[e] !== el.values[e]) dec.components[el.compOf[e]].coeffs[el.where[e]] = r.values[e];
  const jpeg = writeBaselineJpeg(dec, { keep: src });
  return { jpeg, changes: r.changes, nzac: el.nzac, sizeBefore: src.length, sizeAfter: jpeg.length, progressive: !!dec.progressive, h, m2: r.m2, m1: r.m1 };
}

/** Extract -> string; tries luma-only then luma + chroma. Throws DAMAGED when nothing verifies. */
export function jpegStcExtract(bytes, opts = {}) {
  const dec = decodeOrThrow(bytes);
  const key = deriveKey(opts.password, JPEG_LABEL);
  for (const [chroma, id] of [[false, JPEG_TECH_LUMA], [true, JPEG_TECH_COLOR]]) {
    if (chroma && dec.components.length < 2) continue;
    const el = jpegElements(dec, chroma, false);
    if (!codedHeader(el.values, key, id)) continue;
    return new TextDecoder().decode(codedExtract(el.values, { key, techId: id }).bytes);
  }
  throw new Error(DAMAGED);
}

/** Header check only (own-format analyser). */
export function jpegStcProbe(bytes, password) {
  const dec = decodeOrThrow(bytes), key = deriveKey(password, JPEG_LABEL);
  if (codedHeader(jpegElements(dec, false, false).values, key, JPEG_TECH_LUMA)) return true;
  return dec.components.length > 1 && !!codedHeader(jpegElements(dec, true, false).values, key, JPEG_TECH_COLOR);
}

export { DAMAGED };
