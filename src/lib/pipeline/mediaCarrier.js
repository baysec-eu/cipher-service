// Turn an uploaded image / audio file (pipeline bytes value) into the
// "SIMG1:" / "SWAV1:" carriers the image and audio steganography operations
// read. Works in the execution worker and on the main thread:
//  - lossless images (PNG, BMP, GIF, TIFF, PPM): exact pure-JS decode
//    (stegpixel), the same decoder the Steganography view uses first;
//  - other images (JPEG, WebP): createImageBitmap + OffscreenCanvas (or a DOM
//    canvas on the main thread);
//  - WAV: used as is; other audio is decoded ONCE on the main thread (Web Audio,
//    see execution.js) and handed over as WAV (env.preDecodedAudio).
// Images above the pixel budget (the Steganography view's 30 MP) are refused
// before decoding.

import { encodeImageCarrier, encodeAudioCarrier } from '../steganography/mediaOps.js';
import { decodeImageBytes, toRGBA, sniffFormat, MAX_PIXELS, setPixelBudget } from '../stegpixel/imageDecode.js';
import { isImageBytes, isAudioBytes, detectBytesType } from './pipeline.js';
import { audioKey } from './audioKey.js';

export { audioKey };

const cache = new WeakMap(); // bytes -> { image?: string, audio?: string }

function isWav(b) {
  return b.length > 12 && b[0] === 0x52 && b[1] === 0x49 && b[2] === 0x46 && b[3] === 0x46
    && b[8] === 0x57 && b[9] === 0x41 && b[10] === 0x56 && b[11] === 0x45;
}

// Over 30 megapixels is a warning with Continue (the run is repeated with
// allowLarge); only a failed allocation of the decoded buffer is an error.
const CONTINUE = { action: 'continue', label: 'Continue' };
function fatal(message, fix) { const e = new Error(message); e.fatal = true; if (fix) { e.fix = fix; e.fixes = [fix]; } return e; }
const PIXEL_WARN = 30e6;

function budgetCheck(w, h, env) {
  if (w * h > PIXEL_WARN && !(env && env.allowLarge)) {
    throw fatal(`the image is ${w} x ${h} (${(w * h / 1e6).toFixed(1)} megapixels, about ${Math.round(w * h * 4 / 1048576)} MB decoded) - more than ${PIXEL_WARN / 1e6} megapixels; Continue to process it anyway`, CONTINUE);
  }
}

async function imageToCarrier(bytes, mime, env) {
  const fmt = sniffFormat(bytes) || '';
  if (/^(png|bmp|gif|tiff|ppm)$/.test(fmt)) {
    let img = null;
    const large = env && env.allowLarge;
    if (large) setPixelBudget(1e10);
    try { img = decodeImageBytes(bytes); } catch (e) {
      if (/safety limit/.test(e.message)) throw fatal(`${e.message.replace(/ exceeds the .*$/, '')} - more than ${PIXEL_WARN / 1e6} megapixels; Continue to process it anyway`, CONTINUE);
      if (e instanceof RangeError) throw fatal(`the decoded image does not fit in memory (${e.message})`);
      if (typeof createImageBitmap !== 'function') throw e;
    } finally { if (large) setPixelBudget(PIXEL_WARN); }
    if (img) return encodeImageCarrier(img.width, img.height, toRGBA(img));
  }
  if (typeof createImageBitmap !== 'function' || typeof OffscreenCanvas === 'undefined' && typeof document === 'undefined') {
    // No canvas in this context: JPEG through the pure-JS decoder; WebP cannot be decoded here.
    if (fmt === 'jpeg') {
      const { decodeJpegRgba } = await import('../stegjpeg/jpegPixels.js');
      const img = decodeJpegRgba(bytes);
      budgetCheck(img.width, img.height, env);
      return encodeImageCarrier(img.width, img.height, img.data instanceof Uint8Array ? img.data : new Uint8Array(img.data.buffer, img.data.byteOffset, img.data.length));
    }
    throw fatal('this browser cannot decode this image format (WebP / AVIF) in the background worker - convert it to PNG or JPEG');
  }
  const blob = new Blob([bytes], { type: mime || (detectBytesType(bytes) || {}).mime || 'application/octet-stream' });
  const bitmap = await createImageBitmap(blob);
  try {
    budgetCheck(bitmap.width, bitmap.height, env);
    const canvas = typeof OffscreenCanvas !== 'undefined'
      ? new OffscreenCanvas(bitmap.width, bitmap.height)
      : Object.assign(document.createElement('canvas'), { width: bitmap.width, height: bitmap.height });
    const ctx = canvas.getContext('2d', { willReadFrequently: true });
    ctx.drawImage(bitmap, 0, 0);
    const img = ctx.getImageData(0, 0, bitmap.width, bitmap.height);
    return encodeImageCarrier(bitmap.width, bitmap.height, img.data);
  } finally {
    if (typeof bitmap.close === 'function') bitmap.close();
  }
}

async function audioToCarrier(bytes, env) {
  if (isWav(bytes)) return encodeAudioCarrier(bytes);
  const pre = env && env.preDecodedAudio;
  if (pre && pre.key === audioKey(bytes) && pre.wav) return encodeAudioCarrier(new Uint8Array(pre.wav));
  if (typeof document !== 'undefined') {
    const { decodeToWav } = await import('../../components/stegoAudioDecode.js');
    const buf = bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength);
    return encodeAudioCarrier(await decodeToWav(buf));
  }
  throw fatal('this audio format must be decoded by the page first (WAV works directly)');
}

/** mediaConverter for the pipeline: returns a carrier string or null. */
export async function bytesToMediaCarrier(value, kind, env) {
  const bytes = value.bytes;
  const hit = cache.get(bytes) || {};
  if (hit[kind]) return hit[kind];
  let carrier = null;
  if (kind === 'image' && (isImageBytes(bytes) || (value.mime || '').startsWith('image/') || sniffFormat(bytes))) {
    carrier = await imageToCarrier(bytes, value.mime, env);
  } else if (kind === 'audio' && (isAudioBytes(bytes) || (value.mime || '').startsWith('audio/'))) {
    carrier = await audioToCarrier(bytes, env);
  }
  if (carrier) { hit[kind] = carrier; cache.set(bytes, hit); }
  return carrier;
}
