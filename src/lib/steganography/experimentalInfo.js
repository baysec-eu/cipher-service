/**
 * Experimental Embed techniques: ids, labels and the measured survival envelope only (no code, no imports), so
 * the view can list them without loading anything. The code lives in experimental.js and is loaded in the
 * stego worker only when one of these techniques is used.
 *
 *   robust_jpeg      "Survives recompression"        block-mean dither modulation, profile 1
 *   robust_jpeg_q80  "Survives recompression (more capacity)"  profile 2
 *   stc_adaptive     "Adaptive coded (experimental)"  +-1 pixel changes placed by syndrome-trellis codes
 *   jpeg_stc         "Adaptive coded JPEG (experimental)"  +-1 on DCT coefficients of an existing JPEG
 * (robust_jpeg_resize = profile 3: still extracted, not offered.)
 */
export const EXPERIMENTAL_TECHNIQUES = ['robust_jpeg', 'robust_jpeg_q80', 'stc_adaptive', 'jpeg_stc'];
export const EXPERIMENTAL_LABELS = {
  robust_jpeg: 'Survives recompression',
  robust_jpeg_q80: 'Survives recompression (more capacity)',
  stc_adaptive: 'Adaptive coded (experimental)',
  jpeg_stc: 'Adaptive coded JPEG (experimental)',
  robust_jpeg_resize: 'Survives recompression (legacy profile)',
};
/** Tooltips: method names only. */
export const EXPERIMENTAL_TIPS = {
  robust_jpeg: 'Dither modulation of 8x8 luma block means, Reed-Solomon + repetition',
  robust_jpeg_q80: 'Dither modulation of 8x8 luma block means, Reed-Solomon + repetition, less repetition',
  stc_adaptive: '+-1 changes placed by syndrome-trellis codes under a HILL-style cost',
  jpeg_stc: '+-1 on quantised DCT coefficients, syndrome-trellis codes, UERD-style cost; no recompression',
};
/** Profile number of each recompression-proof id (any id extracts any profile: the header names it). */
export const ROBUST_PROFILE_OF = { robust_jpeg: 1, robust_jpeg_q80: 2, robust_jpeg_resize: 3 };
export const isExperimental = (t) => EXPERIMENTAL_TECHNIQUES.includes(t) || t === 'robust_jpeg_resize';
export const EXPERIMENTAL_DAMAGED = 'Data damaged, wrong password or wrong technique';

/**
 * Survival envelope of the recompression-proof mode, measured with 200 photos (800x600) per condition at full
 * payload; a condition is listed when >= 99% decoded exactly. Conditions: Pillow/libjpeg quality 60/70/80/90/95
 * and the tool's encoder at 60/70/90, 4:2:0 and 4:4:4; bicubic resize to 0.75x / 0.5x and back, with no
 * re-encoding or JPEG 70/80/90 in between. Profile 1: 200/200 everywhere. Profile 2: 200/200 except 0.5x + JPEG
 * 70 (94%), 0.5x + JPEG 80 (98%), 0.5x + JPEG 90 (99.5%).
 */
export const ROBUST_ENVELOPE = {
  measured: true,
  supported: {
    1: ['JPEG quality 60-95, 4:2:0 and 4:4:4', 'resized to 0.75x or 0.5x and back to the original size, with or without JPEG 70-90 in between'],
    2: ['JPEG quality 60-95, 4:2:0 and 4:4:4', 'resized to 0.75x and back, with or without JPEG 70-90', 'resized to 0.5x and back only without re-encoding or with JPEG 90'],
    3: ['JPEG quality 60-95, 4:2:0 and 4:4:4', 'resized to 0.75x or 0.5x and back, with or without JPEG 70-90'],
  },
  notSupported: ['quality below 60', 'cropping, rotation, other scale factors or the image kept at a smaller size', 'filters, sharpening, re-photographing', 'transparency (platforms flatten it)'],
};
