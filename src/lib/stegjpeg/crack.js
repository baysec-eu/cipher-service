/**
 * Chunked, cancellable wordlist attacks for the password-seeded DCT schemes
 * (F5, OutGuess). Accept test = plausibility (scheme proof or recognisable
 * content), so wrong keys that happen to yield bytes are not reported.
 *
 * F5 is slow per candidate by construction: every password needs a full
 * Fisher-Yates permutation of all coefficients driven by SHA1PRNG (4 bytes of
 * SHA-1 output per coefficient). f5CrackEstimate() gives the cost up front.
 */
import { decodeJpegCoefficients } from './jpegDecode.js';
import { f5CoeffArray } from './jpegSamples.js';
import { f5Extract, outguessExtract } from './jpegExtract.js';
import { judgePayload } from './plausibility.js';
import { COMMON_PASSWORDS } from './stegHide.js';

function wordsFrom(opts) {
  let list = [];
  if (Array.isArray(opts.wordlist)) list = opts.wordlist;
  else if (typeof opts.wordlist === 'string') list = opts.wordlist.split(/\r?\n/);
  if (opts.useBuiltin !== false) list = list.concat(COMMON_PASSWORDS);
  const seen = new Set(); const out = [];
  for (const w of list) { if (!seen.has(w)) { seen.add(w); out.push(w); } }
  return out;
}

const tick = () => new Promise((r) => setTimeout(r, 0));

/** Seconds per F5 candidate, measured on this image with one throw-away password. */
export function f5CrackEstimate(bytes, words = 1) {
  const dec = decodeJpegCoefficients(bytes);
  if (!dec.ok) return { ok: false, error: dec.error };
  const coeff = f5CoeffArray(dec);
  const t0 = Date.now();
  f5Extract(dec, { password: '\u0000estimate', coeff });
  const per = Math.max(1, Date.now() - t0);
  return { ok: true, coefficients: coeff.length, msPerCandidate: per, estimateMs: per * words };
}

export async function crackF5(bytes, opts = {}) {
  const dec = decodeJpegCoefficients(bytes);
  if (!dec.ok) return { ok: false, error: dec.error };
  const words = wordsFrom(opts);
  const coeff = f5CoeffArray(dec);
  let nonzeroAC = 0; for (let q = 0; q < coeff.length; q++) if (q % 64 !== 0 && coeff[q] !== 0) nonzeroAC++;
  const t0 = Date.now(); let tried = 0;
  for (const pw of words) {
    if (opts.signal && opts.signal.aborted) return { ok: true, found: false, canceled: true, tried, total: words.length };
    const r = f5Extract(dec, { password: pw, coeff, nonzeroAC });
    tried++;
    if (r.ok && r.complete && r.headerConsistent) {
      const j = judgePayload(r.data, { proof: 'consistent F5 header' });
      if (j.status === 'recovered') return { ok: true, found: true, password: pw, tried, total: words.length, ms: Date.now() - t0, result: r, plausibility: j };
    }
    if (opts.onProgress) { const el = Date.now() - t0; opts.onProgress({ tried, total: words.length, password: pw, etaMs: Math.round((el / tried) * (words.length - tried)) }); }
    await (opts.yield ? opts.yield() : tick());
  }
  return { ok: true, found: false, exhausted: true, tried, total: words.length, ms: Date.now() - t0 };
}

export async function crackOutguess(bytes, opts = {}) {
  const dec = decodeJpegCoefficients(bytes);
  if (!dec.ok) return { ok: false, error: dec.error };
  const words = wordsFrom(opts);
  const chunk = opts.chunk || 200;
  const t0 = Date.now(); let tried = 0;
  for (const pw of words) {
    if (opts.signal && opts.signal.aborted) return { ok: true, found: false, canceled: true, tried, total: words.length };
    const r = outguessExtract(dec, { key: pw, ecc: opts.ecc ?? 'auto' });
    tried++;
    if (r.ok) {
      const j = judgePayload(r.data, { proof: r.ecc ? 'Golay decode and padding check' : null });
      if (j.status === 'recovered') return { ok: true, found: true, password: pw, tried, total: words.length, ms: Date.now() - t0, result: r, plausibility: j };
    }
    if (tried % chunk === 0) { if (opts.onProgress) opts.onProgress({ tried, total: words.length, password: pw }); await (opts.yield ? opts.yield() : tick()); }
  }
  return { ok: true, found: false, exhausted: true, tried, total: words.length, ms: Date.now() - t0 };
}
