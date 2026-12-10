/**
 * Own-format check of the experimental Embed techniques (loaded on demand by ownReport.js): the empty password
 * (public key) and the first list passwords, a cheap header check first. Each attempt derives a key (PBKDF2),
 * so the list is capped.
 */
import { stcSpatialProbe, stcSpatialExtract } from '../steganography/stcSpatial.js';
import { robustExtract } from '../steganography/robustJpeg.js';
import { jpegStcProbe, jpegStcExtract } from '../steganography/stcJpeg.js';
import { decodeJpegRgba } from '../stegjpeg/jpegPixels.js';

export const MAX_CODED_PASSWORDS = 20;
const listOf = (words) => [...new Set(['', ...(Array.isArray(words) ? words : [])])].slice(0, MAX_CODED_PASSWORDS + 1);

export function ownCodedImage(img, words, parse) {
  const img8 = { data: img.data instanceof Uint8ClampedArray ? img.data : new Uint8ClampedArray(img.data), width: img.width, height: img.height };
  const list = listOf(words), found = []; let tried = 0;
  for (const [t, probe, extract] of [['stc_adaptive', stcSpatialProbe, stcSpatialExtract], ['robust_jpeg', null, robustExtract]]) {
    for (const pw of list) {
      tried++;
      try {
        if (probe && !probe(img8, pw)) continue;
        const p = parse(extract(img8, { password: pw }));
        if (p) { found.push({ technique: t, password: pw, ...p }); break; }
      } catch (e) { /* header or CRC did not verify */ }
    }
  }
  return { found, tried, capped: (words || []).length > MAX_CODED_PASSWORDS };
}

export function ownCodedJpeg(bytes, words, parse) {
  const b = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  const list = listOf(words), found = []; let tried = 0;
  for (const pw of list) {
    tried++;
    try { if (!jpegStcProbe(b, pw)) continue; const p = parse(jpegStcExtract(b, { password: pw })); if (p) { found.push({ technique: 'jpeg_stc', password: pw, ...p }); break; } } catch (e) { if (/not a usable JPEG|8-bit/.test(e.message || '')) break; }
  }
  let px = null; try { px = decodeJpegRgba(b); } catch (e) { px = null; }
  if (px) for (const pw of list) {
    tried++;
    try { const p = parse(robustExtract(px, { password: pw })); if (p) { found.push({ technique: 'robust_jpeg', password: pw, ...p }); break; } } catch (e) { /* not verified */ }
  }
  return { found, tried, passwordsTried: list.length - 1, capped: (words || []).length > MAX_CODED_PASSWORDS };
}
