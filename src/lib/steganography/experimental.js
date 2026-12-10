/**
 * Experimental Embed techniques (loaded in the stego worker only when one is used; never imported by the view
 * or by the shared modules): "Survives recompression" (robust_jpeg, robust_jpeg_q80), "Adaptive coded"
 * (stc_adaptive) and "Adaptive coded JPEG" (jpeg_stc). Embed jobs write the output, decode it again and read
 * the secret back before anything is offered; they report only measured figures (changes, SSIM / PSNR, size).
 */
import { decodeImageCarrier } from './mediaOps.js';
import { stcSpatialEmbed, stcSpatialExtract, stcSpatialCapacity, defaultH, isGreyImage } from './stcSpatial.js';
import { robustEmbed, robustExtract, robustCapacity } from './robustJpeg.js';
import { jpegStcEmbed, jpegStcExtract, jpegStcCapacity } from './stcJpeg.js';
import { imageQuality } from './clipAware.js';
import { encodePngSmart } from '../stegformats/pngWrite.js';
import { decodeImageBytes, toRGBA } from '../stegpixel/imageDecode.js';
import { decodeJpegRgba } from '../stegjpeg/jpegPixels.js';
import { decodeJpegCoefficients } from '../stegjpeg/jpegDecode.js';
import { ROBUST_PROFILE_OF, EXPERIMENTAL_DAMAGED } from './experimentalInfo.js';

const progress = (f) => { try { if (typeof globalThis.__stegProgress === 'function') globalThis.__stegProgress(f); } catch (e) { /* ignore */ } };
const asBytes = (b) => (b instanceof Uint8Array ? b : new Uint8Array(b));

function embedPixels(img, framed, technique, password) {
  if (technique === 'stc_adaptive') return stcSpatialEmbed(img, framed, { password, onProgress: (f) => progress(0.05 + 0.75 * f) });
  if (ROBUST_PROFILE_OF[technique]) return robustEmbed(img, framed, { password, profile: ROBUST_PROFILE_OF[technique] });
  throw new Error(`unknown experimental technique ${technique}`);
}
function extractPixels(img, technique, password) {
  if (technique === 'stc_adaptive') return stcSpatialExtract(img, { password });
  if (ROBUST_PROFILE_OF[technique]) return robustExtract(img, { password });
  throw new Error(`unknown experimental technique ${technique}`);
}

/**
 * Embed job. input: SIMG1 carrier (pixel techniques) or the JPEG file bytes (jpeg_stc).
 * @returns {{ ok, out: Uint8Array, mime, ext, changes, quality, sizeBefore?, sizeAfter, channels?, progressive? }}
 */
export function embedExperimentalJob(input, framed, technique, password = '') {
  progress(0.02);
  if (technique === 'jpeg_stc') {
    const src = asBytes(input);
    const r = jpegStcEmbed(src, framed, { password, onProgress: (f) => progress(0.05 + 0.75 * f) });
    progress(0.85);
    let back = null; try { back = jpegStcExtract(r.jpeg, { password }); } catch (e) { back = null; }
    let quality = null; try { const a = decodeJpegRgba(src), b = decodeJpegRgba(r.jpeg); quality = imageQuality(a.data, b.data, a.width, a.height); } catch (e) { quality = null; }
    progress(1);
    return { ok: back === framed, out: r.jpeg, mime: 'image/jpeg', ext: 'jpg', changes: r.changes, quality, sizeBefore: r.sizeBefore, sizeAfter: r.sizeAfter, progressive: r.progressive };
  }
  const cover = decodeImageCarrier(input);
  const st = new Uint8ClampedArray(embedPixels(cover, framed, technique, password));
  progress(0.82);
  const { png, channels } = encodePngSmart(cover.width, cover.height, st);
  let back = null;
  try {
    const im = decodeImageBytes(png), px = toRGBA(im), data = px.data || px;
    let same = data.length === st.length; for (let i = 0; same && i < data.length; i++) if (data[i] !== st[i]) same = false;
    back = same ? extractPixels({ data: new Uint8ClampedArray(data), width: im.width, height: im.height }, technique, password) : null;
  } catch (e) { back = null; }
  let changes = 0; for (let i = 0; i < st.length; i++) if ((i & 3) !== 3 && st[i] !== cover.data[i]) changes++;
  const quality = imageQuality(cover.data, st, cover.width, cover.height);
  progress(1);
  return { ok: back === framed, out: png, mime: 'image/png', ext: 'png', changes, quality, sizeAfter: png.length, channels };
}

/** Extract -> string. Throws "Data damaged, wrong password or wrong technique" when nothing verifies. */
export function extractExperimental(input, technique, password = '') {
  if (technique === 'jpeg_stc') return jpegStcExtract(asBytes(input), { password });
  try { return extractPixels(decodeImageCarrier(input), technique, password); } catch (e) { throw new Error(e.message === EXPERIMENTAL_DAMAGED ? e.message : `${EXPERIMENTAL_DAMAGED} (${e.message})`); }
}

// Rough cost model of the trellis (two binary layers, ~4 ns per element and state on a typical desktop core).
const NS_PER_STATE = 4e-9;
/**
 * Rough duration of an embed on this carrier: { seconds, h, elements, note }. Large carriers get the fast
 * setting automatically (smaller constraint height h; the header records it).
 */
export function estimateExperimental(input, technique) {
  if (technique === 'jpeg_stc') {
    const d = decodeJpegCoefficients(asBytes(input));
    if (!d.ok) return { seconds: 0, note: d.error };
    const c = d.components[0], n = c.blocksW * c.blocksH * 63, h = n <= 2.5e5 ? 10 : n <= 1e6 ? 8 : 7;
    return { seconds: Math.max(1, Math.round(2 * n * (1 << h) * NS_PER_STATE + 0.5)), h, elements: n, fast: h < 10 };
  }
  const img = decodeImageCarrier(input);
  if (ROBUST_PROFILE_OF[technique]) return { seconds: Math.max(1, Math.round((img.width * img.height) / 4e6)), elements: img.width * img.height };
  const n = img.width * img.height * (isGreyImage(img) ? 1 : 3), h = defaultH(n);
  return { seconds: Math.max(1, Math.round(2 * n * (1 << h) * NS_PER_STATE + n * 2e-7 + 0.3)), h, elements: n, fast: h < 10 };
}

/** Nominal maximum (bytes of the framed string) for the carrier; the embed job verifies every real embed. */
export function experimentalMaxBytes(input, technique) {
  if (technique === 'jpeg_stc') return jpegStcCapacity(asBytes(input)).bytes;
  const img = decodeImageCarrier(input);
  if (ROBUST_PROFILE_OF[technique]) return robustCapacity(img, ROBUST_PROFILE_OF[technique]).bytes;
  return stcSpatialCapacity(img).bytes;
}
