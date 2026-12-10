/**
 * "Adaptive (coded)": content-adaptive +-1 embedding in pixels, placed by syndrome-trellis codes
 * under a HILL-style cost (see hillCost.js, stcCoded.js).
 *
 * Elements: every R, G, B sample (colour images; the payload splits over the channels by cost,
 * one lambda for all), or the single grey value of a grey image (R = G = B kept equal, so the output
 * stays grey). Wet (never changed): samples at 0 or 255 and every channel of a fully transparent
 * pixel. Alpha is never changed. Extraction needs only the stego image and the password (no password
 * = the fixed public key).
 */
import { codedEmbed, codedExtract, codedHeader, codedCapacityBits, DAMAGED } from './stcCoded.js';
import { deriveKey } from './stcKey.js';
import { hillCost } from './hillCost.js';

export const SPATIAL_TECH_ID = 1;
export const SPATIAL_LABEL = 'stc_adaptive';
export const SPATIAL_MAX_PIXELS = 16e6;

/** Default constraint height for n elements (speed vs coding loss; the header stores the value used). */
export function defaultH(n) { return n <= 2.5e5 ? 10 : n <= 1e6 ? 8 : 7; }

export function isGreyImage(img) {
  const d = img.data, N = img.width * img.height;
  for (let i = 0; i < N; i++) { const o = i * 4; if (d[o] !== d[o + 1] || d[o] !== d[o + 2]) return false; }
  return true;
}

/** Elements (plane-major) and costs of an RGBA image. */
export function spatialElements(img, withCosts = true) {
  const { data: d, width: w, height: h } = img, N = w * h;
  if (N > SPATIAL_MAX_PIXELS) throw new Error(`adaptive (coded) is limited to ${SPATIAL_MAX_PIXELS / 1e6} megapixels here`);
  const grey = isGreyImage(img), P = grey ? 1 : 3;
  const values = new Int32Array(N * P);
  for (let c = 0; c < P; c++) for (let i = 0; i < N; i++) values[c * N + i] = d[i * 4 + c];
  let costs = null;
  if (withCosts) {
    costs = new Float32Array(N * P);
    for (let c = 0; c < P; c++) {
      const cc = withCosts === 'wet' ? null : hillCost(values.subarray(c * N, (c + 1) * N), w, h);
      for (let i = 0; i < N; i++) { const v = values[c * N + i]; costs[c * N + i] = v === 0 || v === 255 || d[i * 4 + 3] === 0 ? Infinity : cc ? cc[i] : 1; }
    }
  }
  return { grey, P, N, values, costs };
}

const enc = new TextEncoder();
const progress = (f) => { try { if (typeof globalThis.__stegProgress === 'function') globalThis.__stegProgress(f); } catch (e) { /* ignore */ } };

/** Embed (string payload) -> RGBA Uint8ClampedArray. opts: { password, h } */
export function stcSpatialEmbed(img, message, opts = {}) {
  const el = spatialElements(img);
  const bytes = enc.encode(String(message));
  const cap = codedCapacityBits(el.costs);
  if (bytes.length * 8 > cap) throw new Error(`payload too large for adaptive (coded): ${bytes.length} bytes, at most ${Math.floor(cap / 8)}`);
  const key = deriveKey(opts.password, SPATIAL_LABEL);
  const r = codedEmbed(el.values, el.costs, bytes, { key, techId: SPATIAL_TECH_ID, h: opts.h || defaultH(el.values.length), lo: 0, hi: 255, onProgress: opts.onProgress || progress });
  const out = new Uint8ClampedArray(img.data);
  for (let c = 0; c < el.P; c++) for (let i = 0; i < el.N; i++) {
    const v = r.values[c * el.N + i];
    if (el.grey) { out[i * 4] = v; out[i * 4 + 1] = v; out[i * 4 + 2] = v; } else out[i * 4 + c] = v;
  }
  if (opts.stats) opts.stats(r);
  return out;
}

/** Extract -> string (throws DAMAGED when the password / technique does not match). */
export function stcSpatialExtract(img, opts = {}) {
  const el = spatialElements(img, false);
  const { bytes } = codedExtract(el.values, { key: deriveKey(opts.password, SPATIAL_LABEL), techId: SPATIAL_TECH_ID });
  return new TextDecoder().decode(bytes);
}

/** True when the header verifies under this password (cheap check used by the own-format analyser). */
const probeCache = new WeakMap();
export function stcSpatialProbe(img, password) {
  let el = probeCache.get(img.data);
  if (!el) { el = spatialElements(img, false); probeCache.set(img.data, el); }
  return !!codedHeader(el.values, deriveKey(password, SPATIAL_LABEL), SPATIAL_TECH_ID);
}

/** Nominal capacity in bytes (1 bit per usable element, minus header room). */
export function stcSpatialCapacity(img) {
  const el = spatialElements(img, 'wet');
  let usable = 0; for (let i = 0; i < el.costs.length; i++) if (el.costs[i] < Infinity) usable++;
  return { bytes: Math.floor(codedCapacityBits(el.costs) / 8), elements: el.values.length, usable, grey: el.grey };
}

export { DAMAGED };
