/**
 * "This tool's own embedding": try every image technique of Embed mode (and the
 * audio LSB layout) with the empty password and each list password; accept only
 * a payload that passes the technique's own checks and parses (text or the
 * STGF1 file container). Pure, worker friendly.
 */
import { stegExtractImage, stegExtractAudio, encodeImageCarrier, encodeAudioCarrier } from '../steganography/mediaOps.js';
import { unframePayload } from './capacity.js';

/** Keyed experimental formats are read with the empty password and the list passwords only. */
export const CODED_NOTE = 'coded embeds need the password';

const OWN_IMAGE = ['lsb', 'lsb_enhanced', 'pvd', 'adaptive', 'dct', 'dwt'];
const PASSWORDED = new Set(['lsb_enhanced']);
const MAX_PASSWORDS = 500;
const enc = new TextEncoder();
const dec = new TextDecoder();

function parsePayload(str) {
  if (typeof str !== 'string' || !str.length) return null;
  // Framed payloads (Embed adds length + CRC-32): a failed check is not a payload; a passed one is verified.
  const uf = unframePayload(str);
  if (uf.framed && !uf.ok) return null;
  str = uf.payload;
  if (!str.length) return null;
  if (str.startsWith('STGF1:')) {
    try {
      const bin = atob(str.slice(6));
      const c = Uint8Array.from(bin, (ch) => ch.charCodeAt(0));
      const ml = c[0] | (c[1] << 8);
      const meta = JSON.parse(dec.decode(c.subarray(2, 2 + ml)));
      return { kind: 'file', name: meta.name, data: c.slice(2 + ml), preview: `file "${meta.name}" (${c.length - 2 - ml} bytes)` };
    } catch (e) { return null; }
  }
  // Judge as text by code points (UTF-8 multi-byte letters and emoji are text, not noise).
  const b = enc.encode(str);
  let text;
  try { text = new TextDecoder('utf-8', { fatal: true }).decode(b); } catch (e) { return null; }
  const cps = Array.from(text);
  if (!cps.length || cps.includes('\uFFFD')) return null;
  const printable = cps.filter((c) => c === '\t' || c === '\n' || c === '\r' || !/[\p{Cc}\p{Cn}\p{Co}\p{Cs}]/u.test(c)).length;
  if (printable / cps.length < 0.9) return null;
  return { kind: 'text', data: b, preview: text.slice(0, 160) };
}

export function ownImageExtract(img, words) {
  const carrier = encodeImageCarrier(img.width, img.height, img.data instanceof Uint8ClampedArray ? img.data : new Uint8ClampedArray(img.data));
  const list = [...new Set(['', ...(Array.isArray(words) ? words : [])])].slice(0, MAX_PASSWORDS + 1);
  const found = [];
  let tried = 0;
  for (const t of OWN_IMAGE) {
    const pws = PASSWORDED.has(t) ? list : [''];
    for (const pw of pws) {
      tried++;
      let out;
      try { out = stegExtractImage(carrier, t, pw); } catch (e) { continue; }
      const p = parsePayload(out);
      if (p) { found.push({ technique: t, password: pw, ...p }); break; }
    }
  }
  // Spread spectrum is non-blind: extraction needs the original cover image, so it cannot be tried here.
  return { found, tried, passwordsTried: list.length - 1, capped: (words || []).length > MAX_PASSWORDS, notTried: ['spread_spectrum (needs the original cover image)'] };
}

/**
 * Own formats including the experimental ones (recompression-proof, adaptive coded). Their code is loaded only
 * here, on demand (ownCoded.js), so the plain check above stays as small as before.
 */
export async function ownImageExtractAll(img, words) {
  const base = ownImageExtract(img, words);
  try {
    const { ownCodedImage } = await import('./ownCoded.js');
    const c = ownCodedImage(img, words, parsePayload);
    return { ...base, found: [...base.found, ...c.found], tried: base.tried + c.tried, codedNote: CODED_NOTE, codedCapped: c.capped };
  } catch (e) { return base; }
}

/** JPEG files: adaptive coded JPEG on the coefficients, recompression-proof mode on the decoded pixels (loaded on demand). */
export async function ownJpegExtract(bytes, words) {
  const { ownCodedJpeg } = await import('./ownCoded.js');
  return { ...ownCodedJpeg(bytes, words, parsePayload), codedNote: CODED_NOTE, notTried: [] };
}

export function ownAudioExtract(wavBytes) {
  const found = [];
  try {
    const out = stegExtractAudio(encodeAudioCarrier(wavBytes));
    const p = parsePayload(out);
    if (p) found.push({ technique: 'audio lsb (left channel, after 1000 frames)', password: '', ...p });
  } catch (e) { /* not embedded with this tool */ }
  return { found, tried: 1 };
}
