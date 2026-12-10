/**
 * Integrity framing and real (verified) capacity for Embed mode (pure, worker friendly).
 *
 * Framing: "STGC1:" + CRC-32 (8 hex) + ":" + payload. Extract checks the CRC and
 * reports damage instead of returning text; unframed (older) payloads still read.
 */
import { stegEmbedImage, stegExtractImage, stegAnalyzeCapacity, decodeImageCarrier, encodeImageCarrier, stegEmbedPixels, stegExtractPixels } from '../steganography/mediaOps.js';
const stegEmbedCarrierFrom = (w, h, data) => encodeImageCarrier(w, h, data);
import { imageQuality } from '../steganography/clipAware.js';
import { encodePngSmart } from './pngWrite.js';
import { decodeImageBytes, toRGBA } from '../stegpixel/imageDecode.js';

const CRC_T = (() => { const t = new Uint32Array(256); for (let n = 0; n < 256; n++) { let c = n; for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1; t[n] = c >>> 0; } return t; })();
export function crc32(bytes) { let c = 0xffffffff; for (let i = 0; i < bytes.length; i++) c = CRC_T[(c ^ bytes[i]) & 0xff] ^ (c >>> 8); return (c ^ 0xffffffff) >>> 0; }

export const FRAME_PREFIX = 'STGC1:';
export const FRAME_OVERHEAD = FRAME_PREFIX.length + 9; // prefix + 8 hex + ':'

export function framePayload(str) {
  const crc = crc32(new TextEncoder().encode(str)).toString(16).padStart(8, '0');
  return `${FRAME_PREFIX}${crc}:${str}`;
}

/** @returns {{ framed: boolean, ok: boolean, payload: string }} */
export function unframePayload(str) {
  if (typeof str !== 'string' || !str.startsWith(FRAME_PREFIX)) return { framed: false, ok: true, payload: str };
  const crc = str.slice(FRAME_PREFIX.length, FRAME_PREFIX.length + 8), body = str.slice(FRAME_OVERHEAD);
  const ok = str[FRAME_PREFIX.length + 8] === ':' && crc32(new TextEncoder().encode(body)).toString(16).padStart(8, '0') === crc;
  return { framed: true, ok, payload: body };
}

const advertised = (carrier, technique) => { const m = /Max payload:\s*(\d+)\s*bytes/.exec(stegAnalyzeCapacity(carrier, technique) || ''); return m ? +m[1] : 0; };

// Three payload shapes: random printable ASCII, multi-byte UTF-8 text, and a long run of one character.
function testPayload(kind, n) {
  let s = '', x = 12345 + kind * 7919;
  const nx = () => { x = (x * 1103515245 + 12345) >>> 0; return x >>> 16; };
  if (kind === 0) { for (let i = 0; i < n; i++) s += String.fromCharCode(32 + (nx() % 95)); return s; }
  if (kind === 2) return 'a'.repeat(n);
  const pool = ['ż', 'ó', 'ł', 'ć', 'ę', 'ś', 'ą', 'ź', 'ń', 'a', 'b', ' ', 'k', 'z', '\u{1F511}'];
  const enc = new TextEncoder(); let len = 0;
  while (len < n) { const c = pool[nx() % pool.length]; const l = enc.encode(c).length; if (len + l > n) { s += 'x'.repeat(n - len); break; } s += c; len += l; }
  return s;
}

// Pixel-level checks on a decoded cover (decoded once per carrier; no base64 round trips).
let coverCache = { carrier: null, img: null };
const coverOf = (carrier) => { if (coverCache.carrier !== carrier) coverCache = { carrier, img: decodeImageCarrier(carrier) }; return coverCache.img; };
function survives(carrier, technique, password, n, kind = 0) {
  try {
    const cover = coverOf(carrier);
    const framed = framePayload(testPayload(kind, n));
    const st = { data: stegEmbedPixels(cover, framed, technique, password), width: cover.width, height: cover.height };
    // spread spectrum extracts against the original image (the cover is at hand when Embed checks)
    return stegExtractPixels(st, technique, password, technique === 'spread_spectrum' ? cover : undefined) === framed;
  } catch (e) { return false; }
}
const allSurvive = (carrier, technique, password, n) => [0, 1, 2].every((k) => survives(carrier, technique, password, n, k));
const progress = (f, partial) => { try { if (typeof globalThis.__stegProgress === 'function') globalThis.__stegProgress(f, partial); } catch (e) { /* ignore */ } };

/** SSIM / PSNR of the image after embedding n bytes (random printable payload). */
function qualityAt(carrier, technique, password, n) {
  try {
    const cover = coverOf(carrier);
    const st = stegEmbedPixels(cover, framePayload(testPayload(0, n)), technique, password);
    return imageQuality(cover.data, st, cover.width, cover.height);
  } catch (e) { return null; }
}
export const SPREAD_MAX_PIXELS = 2e6;

/**
 * Payload size (bytes, excluding framing) that embeds and reads back byte-exact for this carrier and
 * technique, within a time budget. { advertised, verified, exact, partial, recommended, quality }:
 *  - exact: the advertised capacity itself survives with three payload shapes (ASCII, UTF-8, one byte repeated);
 *  - otherwise verified is a lower bound: a coarse halving search gives a first "at least" quickly (reported
 *    through progress), a binary search refines it until the budget runs out (partial = true then);
 *  - recommended: the largest of 100/75/50/35/25/15/10% of verified whose SSIM stays >= 0.96.
 */
export function verifiedCapacity(carrier, technique, password = '', budgetMs = 20000) {
  const t0 = Date.now(), left = () => budgetMs - (Date.now() - t0), late = () => left() <= 0;
  if (technique === 'spread_spectrum') { const d = decodeImageCarrier(carrier); if (d.width * d.height > SPREAD_MAX_PIXELS) return { advertised: 0, verified: 0, exact: true, limit: `spread spectrum is limited to ${SPREAD_MAX_PIXELS / 1e6} megapixels here (this image has ${((d.width * d.height) / 1e6).toFixed(1)})` }; }
  const adv = Math.max(0, advertised(carrier, technique) - FRAME_OVERHEAD);
  if (!adv) return { advertised: 0, verified: 0, exact: true };
  progress(0.02);
  // Probe a small payload first: gives a quick "at least" and the time per byte, so no check is started that
  // cannot finish inside the budget.
  let v = 0, exact = false, partial = false;
  const n0 = Math.max(1, Math.min(adv, 4096, Math.floor(adv * 0.02) || 1));
  const tp = Date.now(); const p0 = survives(carrier, technique, password, n0, 0); const t0p = Date.now() - tp;
  let lo = p0 ? n0 : 0, hi = adv;
  if (p0) progress(0.1, { verified: n0, exact: false });
  // cost model t(n) = a + b * n from two probes (most of a small probe is fixed cost: decoding, setup)
  let a = t0p, b = 0;
  const n1 = Math.min(adv, n0 * 32);
  if (p0 && n1 > n0 && t0p * 2 < left()) {
    const t1s = Date.now(); const p1 = survives(carrier, technique, password, n1, 0); const t1 = Date.now() - t1s;
    b = Math.max(0, (t1 - t0p) / (n1 - n0)); a = Math.max(0, t0p - b * n0);
    if (p1) { lo = n1; progress(0.2, { verified: n1, exact: false }); }
  } else b = t0p / n0;
  const fits = (n, times = 1) => (a + b * n) * times * 1.2 < left();
  if (p0 && fits(adv) && survives(carrier, technique, password, adv, 0)) {
    lo = adv; progress(0.35, { verified: adv, exact: false });
    const more = fits(adv, 2) && survives(carrier, technique, password, adv, 1) && survives(carrier, technique, password, adv, 2);
    if (more) { v = adv; exact = true; } else { v = adv; partial = true; }
  }
  if (!v) {
    if (!p0) { // small payload fails: search downwards
      let n = Math.floor(n0 / 2); hi = n0;
      while (n > 0 && !late()) { if (survives(carrier, technique, password, n, 0)) { lo = n; break; } hi = n; n = Math.floor(n / 2); }
    }
    let it = 0; const steps = Math.ceil(Math.log2(Math.max(2, hi - lo)));
    while (hi - lo > Math.max(1, adv / 2000) && !late()) {
      let mid = Math.floor((lo + hi) / 2);
      if (!fits(mid)) { mid = b > 0 ? Math.floor((left() / 1.2 - a) / b) : mid; if (mid <= lo) break; hi = Math.min(hi, mid + 1); partial = true; }
      if (survives(carrier, technique, password, mid, 0)) lo = mid; else hi = mid;
      progress(0.3 + 0.5 * (++it / steps), { verified: Math.floor(lo * 0.98), exact: false });
    }
    if (hi - lo > Math.max(1, adv / 2000)) partial = true;
    v = Math.floor(lo * 0.98);
    for (let k = 0; k < 6 && v > 0 && fits(v, 3) && !allSurvive(carrier, technique, password, v); k++) v = Math.floor(v * 0.95);
  }
  progress(0.85, { verified: v, exact });
  // Recommended fill: largest share whose SSIM stays >= 0.96, searched upwards from 15% (own small budget).
  let recommended = null, quality = null; const tq = Date.now(), qOk = () => Date.now() - tq < 8000 && fits(v * 0.5);
  if (v > 0) {
    const up = [0.15, 0.25, 0.35, 0.5, 0.75, 1], down = [0.1, 0.05, 0.02];
    const q15 = qualityAt(carrier, technique, password, Math.max(1, Math.floor(v * up[0])));
    if (q15 && q15.ssim >= 0.96) {
      recommended = Math.max(1, Math.floor(v * up[0])); quality = q15;
      for (const f of up.slice(1)) { if (!qOk()) { partial = true; break; } const m = Math.floor(v * f), q = qualityAt(carrier, technique, password, m); if (!q || q.ssim < 0.96) break; recommended = m; quality = q; }
    } else if (q15) {
      recommended = Math.max(1, Math.floor(v * up[0])); quality = q15;
      for (const f of down) { const m = Math.max(1, Math.floor(v * f)); const q = qualityAt(carrier, technique, password, m); if (!q) break; recommended = m; quality = q; if (q.ssim >= 0.96 || Date.now() - tq > 8000) break; }
    }
  }
  // expected PNG size at the recommended fill (the stego output is a lossless PNG; noise-like changes grow it)
  let pngSize = null;
  if (recommended && fits(recommended)) { try { const cover = coverOf(carrier); const st = stegEmbedPixels(cover, framePayload(testPayload(0, recommended)), technique, password); pngSize = encodePngSmart(cover.width, cover.height, st).png.length; } catch (e) { pngSize = null; } }
  progress(1);
  return { advertised: adv, verified: Math.max(0, v), exact, partial, recommended, quality, pngSize };
}

/**
 * Embed in the worker: embed, write the PNG, decode that PNG again and extract (read-back), measure quality.
 * { png, ok, back, quality, channels }
 */
export function embedImageJob(carrier, framed, technique, password) {
  progress(0.05);
  const cover = decodeImageCarrier(carrier);
  const st = { data: new Uint8ClampedArray(stegEmbedPixels(cover, framed, technique, password)), width: cover.width, height: cover.height };
  progress(0.35);
  const { png, channels } = encodePngSmart(st.width, st.height, st.data);
  progress(0.6);
  // Read-back from the written PNG: its pixels must equal the stego pixels, and they must extract to the secret.
  let back = null;
  try {
    const im = decodeImageBytes(png); const r = toRGBA(im); const data = r.data || r;
    let same = data.length === st.data.length; for (let i = 0; same && i < data.length; i++) if (data[i] !== st.data[i]) same = false;
    back = same ? stegExtractPixels({ data, width: im.width, height: im.height }, technique, password, technique === 'spread_spectrum' ? cover : undefined) : null;
  } catch (e) { back = null; }
  progress(0.85);
  const quality = imageQuality(cover.data, st.data, cover.width, cover.height);
  progress(1);
  return { png, ok: back === framed, back: back === framed ? null : back, quality, channels, size: png.length };
}
