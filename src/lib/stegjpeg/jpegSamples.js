/**
 * Helpers that turn decoded JPEG coefficients into the flat sample streams the
 * extractors read. All of these mirror a specific reference tool's iteration
 * order so an extractor can be verified byte-for-byte against that tool.
 */

import { decodeJpegCoefficients, realBlocks, ZIGZAG } from './jpegDecode.js';

/**
 * libjpeg-order coefficient stream: for each component in frame order, each
 * real block in row-major order, the 64 coefficients in ZIG-ZAG order (the
 * layout jpeg_read_coefficients exposes and that jsteg, steghide and F5 all
 * iterate over). Returns Int32Array plus per-coefficient component index.
 * componentOf[i] = component index; blockIndexOf lets callers map back.
 */
export function libjpegCoeffStream(dec) {
  let total = 0;
  for (const c of dec.components) total += c.blocksW * c.blocksH * 64;
  const out = new Int32Array(total);
  const compOf = new Uint8Array(total);
  let p = 0;
  dec.components.forEach((c, ci) => {
    const rb = realBlocks(c);
    const blocks = c.blocksW * c.blocksH;
    for (let bl = 0; bl < blocks; bl++) {
      const base = bl * 64;
      for (let k = 0; k < 64; k++) { out[p] = rb[base + ZIGZAG[k]]; compOf[p] = ci; p++; }
    }
  });
  return { coeffs: out, componentOf: compOf, componentCount: dec.components.length };
}

/** Only the luminance (component 0) coefficient stream in libjpeg zig-zag order. */
export function luminanceCoeffStream(dec) {
  const c = dec.components[0];
  const rb = realBlocks(c);
  const blocks = c.blocksW * c.blocksH;
  const out = new Int32Array(blocks * 64);
  let p = 0;
  for (let bl = 0; bl < blocks; bl++) { const base = bl * 64; for (let k = 0; k < 64; k++) out[p++] = rb[base + ZIGZAG[k]]; }
  return out;
}

/**
 * MCU-interleaved block order (the order entropy decoders - jsteg, F5 - visit
 * blocks). Returns an array of { comp, base } where base is the offset into
 * dec.components[comp].coeffs of the block's first (natural-order) coefficient.
 * Within an MCU the order is: for each component, for y in 0..v-1, for x in
 * 0..h-1, which is exactly the order the scan was decoded in.
 */
export function mcuBlockOrder(dec) {
  const order = [];
  const single = dec.components.length === 1;
  if (single) {
    const c = dec.components[0];
    for (let r = 0; r < c.blocksH; r++) for (let col = 0; col < c.blocksW; col++) order.push({ comp: 0, base: (r * c.paddedBlocksW + col) * 64 });
    return order;
  }
  const mcusX = Math.max(...dec.components.map((c) => Math.ceil(c.paddedBlocksW / c.h)));
  const mcusY = Math.max(...dec.components.map((c) => Math.ceil(c.paddedBlocksH / c.v)));
  for (let my = 0; my < mcusY; my++) {
    for (let mx = 0; mx < mcusX; mx++) {
      dec.components.forEach((c, ci) => {
        for (let y = 0; y < c.v; y++) {
          for (let x = 0; x < c.h; x++) {
            const row = my * c.v + y, col = mx * c.h + x;
            order.push({ comp: ci, base: (row * c.paddedBlocksW + col) * 64 });
          }
        }
      });
    }
  }
  return order;
}

/**
 * F5-style logical coefficient array: MCU-interleaved blocks, 64 ZIG-ZAG-order
 * coefficients per block - exactly the matthewgao F5 HuffmanDecode.decode()
 * buffer (which stores ZZ[lp]). The F5 extractor applies F5's deZigZag mapping
 * when indexing, identical to its Extract.java.
 */
export function f5CoeffArray(dec) {
  const order = mcuBlockOrder(dec);
  const out = new Int32Array(order.length * 64);
  let p = 0;
  for (const { comp, base } of order) {
    const co = dec.components[comp].coeffs;
    for (let k = 0; k < 64; k++) out[p++] = co[base + ZIGZAG[k]];
  }
  return out;
}

/** Convenience: decode and return { ok, error, dec }. */
export function decodeOrError(bytes) {
  const dec = decodeJpegCoefficients(bytes);
  if (!dec.ok) return { ok: false, error: dec.error, dec };
  return { ok: true, dec };
}
