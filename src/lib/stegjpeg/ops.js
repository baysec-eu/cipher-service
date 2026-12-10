/**
 * JPEG-domain steganography pack: catalogue operations and UI functions.
 *
 * UI (structured) functions:
 *   inspectJpeg(bytes)                       -> structure object (markers, tables, APPn, thumbnails, gaps, trailing data)
 *   jpegCoefficients(bytes)                  -> { ok, width, height, components:[{id,h,v,blocksW,blocksH,quant,coeffs}] }
 *   extractWith(scheme, bytes, opts)         -> { ok, data?, ... } scheme: jsteg | jsteg_magic | dct_lsb | f5 | outguess | steghide
 *   crackSteghide(bytes, {wordlist, onProgress, signal, useBuiltin, chunk}) -> Promise<{ found, password?, result?, tried, total }>
 *   jpegDetectors(bytes)                     -> { ok, results:[{id,name,verdict,score,threshold,detail}], chiCurve, ... }
 *   jpegHistogramData(bytes, range)          -> chart data (global + per-frequency histograms)
 *   crackF5(bytes, opts), crackOutguess(bytes, opts) -> same chunked/cancellable shape as crackSteghide
 *   f5CrackEstimate(bytes, nWords)           -> { msPerCandidate, estimateMs, coefficients }
 */

import { toBytes, bytesToHex, bytesToBase64 } from '../binary/binUtils.js';
import { decodeJpegCoefficients, realBlocks, markerName } from './jpegDecode.js';
import { inspectJpegStruct, inspectJpeg as inspectJpegReport } from './jpegInspect.js';
import { jstegClassic, jstegMagic, dctLsb, f5Extract, outguessExtract } from './jpegExtract.js';
import { steghideExtract, crackSteghide as crackSteghideCore, steghideSamples, COMMON_PASSWORDS } from './stegHide.js';
import { jpegDetectorsBytes, dctHistograms } from './jpegDetect.js';
import { judgePayload, verdictLine } from './plausibility.js';
import { crackF5 as crackF5Core, crackOutguess as crackOutguessCore, f5CrackEstimate as f5EstimateCore } from './crack.js';

// ---------------------------------------------------------------------------
// structured UI functions
// ---------------------------------------------------------------------------
export function inspectJpeg(bytes) { return inspectJpegStruct(asBytes(bytes)); }

export function jpegCoefficients(bytes) {
  const dec = decodeJpegCoefficients(asBytes(bytes));
  if (!dec.ok) return { ok: false, error: dec.error };
  return {
    ok: true, width: dec.width, height: dec.height, precision: dec.precision, progressive: dec.progressive,
    components: dec.components.map((c) => ({ id: c.id, h: c.h, v: c.v, blocksW: c.blocksW, blocksH: c.blocksH, quant: c.quant, coeffs: realBlocks(c) })),
    warnings: dec.walk.warnings,
  };
}

export function extractWith(scheme, bytes, opts = {}) {
  const r = extractRaw(scheme, bytes, opts);
  if (r && r.ok && r.data && scheme !== 'dct_lsb') {
    let ctx = {};
    if (scheme === 'steghide') ctx = { proof: 'steghide header magic' + (r.crcOK ? ' and CRC32' : '') };
    else if (scheme === 'jsteg_magic' && r.magic && !r.truncated) ctx = { proof: '"jsteg" header' };
    else if (scheme === 'outguess' && r.ecc) ctx = { proof: 'Golay decode and padding check' };
    else if (scheme === 'f5') ctx = { declared: r.length, available: r.data.length, proof: r.headerConsistent && r.complete ? 'consistent F5 header' : null };
    r.plausibility = judgePayload(r.data, ctx);
  }
  return r;
}

function extractRaw(scheme, bytes, opts = {}) {
  const b = asBytes(bytes);
  if (scheme === 'steghide') return steghideExtract(b, opts.password || '', opts);
  const dec = decodeJpegCoefficients(b);
  if (!dec.ok) return { ok: false, error: dec.error };
  switch (scheme) {
    case 'jsteg': return jstegClassic(dec);
    case 'jsteg_magic': return jstegMagic(dec, opts);
    case 'dct_lsb': return { ok: true, data: dctLsb(dec, opts) };
    case 'f5': return f5Extract(dec, opts);
    case 'outguess': return outguessExtract(dec, opts);
    default: return { ok: false, error: `unknown scheme "${scheme}" (expected jsteg, jsteg_magic, dct_lsb, f5, outguess or steghide)` };
  }
}

export function crackSteghide(bytes, opts = {}) { return crackSteghideCore(asBytes(bytes), opts); }
export function crackF5(bytes, opts = {}) { return crackF5Core(asBytes(bytes), opts); }
export function crackOutguess(bytes, opts = {}) { return crackOutguessCore(asBytes(bytes), opts); }
export function f5CrackEstimate(bytes, words = 1) { return f5EstimateCore(asBytes(bytes), words); }

export function jpegDetectors(bytes) { return jpegDetectorsBytes(asBytes(bytes)); }

export function jpegHistogramData(bytes, range = 20) {
  const dec = decodeJpegCoefficients(asBytes(bytes));
  if (!dec.ok) return { ok: false, error: dec.error };
  return { ok: true, ...dctHistograms(dec, range) };
}

function asBytes(x) { return x instanceof Uint8Array ? x : toBytes(x); }

// ---------------------------------------------------------------------------
// report helpers
// ---------------------------------------------------------------------------
const head = (t) => t + '\n' + '='.repeat(t.length);

function readInput(input, kind = 'JPEG') {
  let bytes;
  try { bytes = toBytes(input); } catch { return { error: 'Error: could not read input (expected hex, base64 or a data URL of a file).' }; }
  if (!bytes || bytes.length < 4) return { error: `Error: input is empty or too short to be a ${kind} file.` };
  return { bytes };
}

function isPrintable(b) {
  if (!b.length) return true;
  let ok = 0;
  for (const c of b) if (c === 9 || c === 10 || c === 13 || (c >= 32 && c < 127)) ok++;
  return ok / b.length > 0.95;
}

function fmtBytes(data, fmt) {
  const f = fmt || 'auto';
  if (f === 'hex') return bytesToHex(data);
  if (f === 'base64') return bytesToBase64(data);
  if (f === 'dataurl') return 'data:application/octet-stream;base64,' + bytesToBase64(data);
  if (f === 'text') return latin1(data);
  return isPrintable(data) ? latin1(data) : bytesToHex(data);
}
function latin1(b) { let s = ''; for (let i = 0; i < b.length; i++) s += String.fromCharCode(b[i]); return s; }

function payloadBlock(L, data, fmt) {
  L.push(`Payload (${data.length} bytes, ${fmt === 'auto' || !fmt ? (isPrintable(data) ? 'text' : 'hex') : fmt}):`);
  L.push(fmtBytes(data, fmt));
}

/** Judge plausibility, then show bytes only when plausible or explicitly requested. */
function judgedBlock(L, data, fmt, ctx, showRaw) {
  const j = judgePayload(data, ctx);
  L.push(verdictLine(j));
  if (j.status === 'recovered') payloadBlock(L, data, fmt);
  else if (j.status === 'implausible') {
    if (showRaw === true || showRaw === 'true') { L.push(`Raw bytes (${data.length}), shown because "show implausible data" is on:`); L.push(fmtBytes(data, fmt === 'auto' ? 'hex' : fmt)); }
    else L.push(`${data.length} bytes withheld; turn on "show implausible data" to see them.`);
  }
  return j;
}

function decodeOrMsg(bytes) {
  const dec = decodeJpegCoefficients(bytes);
  if (!dec.ok) return { error: `Error: ${dec.error}. Expected a baseline or progressive Huffman-coded JPEG.` };
  return { dec };
}

// ---------------------------------------------------------------------------
// report operations
// ---------------------------------------------------------------------------
export function opInspect(input) {
  return inspectJpegReport(input);
}

export function opCoefficients(input, stegjpegCoefComponent, stegjpegCoefBlocks) {
  const r = readInput(input); if (r.error) return r.error;
  const d = decodeOrMsg(r.bytes); if (d.error) return d.error;
  const dec = d.dec;
  const L = [head('JPEG DCT Coefficients')];
  L.push(`${dec.width} x ${dec.height}, ${dec.precision}-bit, ${dec.progressive ? 'progressive' : 'sequential'}, ${dec.walk.scans.length} scan(s)`);
  for (const c of dec.components) L.push(`Component ${c.id}: sampling ${c.h}x${c.v}, ${c.blocksW} x ${c.blocksH} blocks (${c.blocksW * c.blocksH * 64} coefficients), quant table ${c.tq}`);
  const ci = Math.max(0, Math.min(dec.components.length - 1, (parseInt(stegjpegCoefComponent, 10) || 1) - 1));
  const c = dec.components[ci];
  const rb = realBlocks(c);
  const total = c.blocksW * c.blocksH;
  let n = parseInt(stegjpegCoefBlocks, 10);
  if (!Number.isFinite(n) || n <= 0) n = total;
  n = Math.min(n, total);
  L.push('');
  L.push(`Component ${c.id} blocks 0..${n - 1} of ${total} (natural order, row-major):`);
  for (let bl = 0; bl < n; bl++) {
    L.push(`block ${bl} (row ${Math.floor(bl / c.blocksW)}, col ${bl % c.blocksW}):`);
    for (let y = 0; y < 8; y++) L.push('  ' + Array.from(rb.subarray(bl * 64 + y * 8, bl * 64 + y * 8 + 8)).map((v) => String(v).padStart(5)).join(''));
  }
  if (n < total) L.push(`(${total - n} more blocks not listed because the block-count parameter is ${n}; set it to 0 to list all)`);
  if (dec.walk.warnings.length) { L.push(''); L.push('Warnings:'); for (const w of dec.walk.warnings) L.push('  - ' + w); }
  return L.join('\n');
}

export function opHistogram(input, stegjpegHistRange, stegjpegHistFreq) {
  const r = readInput(input); if (r.error) return r.error;
  const d = decodeOrMsg(r.bytes); if (d.error) return d.error;
  const R = Math.max(1, Math.min(1024, parseInt(stegjpegHistRange, 10) || 20));
  const h = dctHistograms(d.dec, R);
  const L = [head('JPEG DCT Histogram')];
  L.push(`AC coefficients: ${h.totals.acCoefficients}, zeros ${h.totals.zeros}, ones ${h.totals.ones}, minus ones ${h.totals.minusOnes}`);
  const freq = String(stegjpegHistFreq || 'global').trim();
  let hist, label;
  if (freq === 'global' || freq === '') { hist = h.global; label = 'all components, all AC positions'; }
  else {
    const k = parseInt(freq, 10);
    if (!(k >= 1 && k <= 63)) return 'Error: frequency must be "global" or a natural-order AC index 1-63 (1 = first horizontal frequency, 8 = first vertical).';
    hist = h.perFrequency[k]; label = `luminance, natural index ${k} (row ${Math.floor(k / 8)}, col ${k % 8})`;
  }
  L.push(`Histogram: ${label}, values -${R}..${R}`);
  const max = Math.max(1, ...hist.counts);
  L.push(`  < -${R}: ${hist.below}`);
  hist.counts.forEach((cnt, i) => L.push(`  ${String(i - R).padStart(5)}: ${String(cnt).padStart(8)} ${'#'.repeat(Math.round((cnt / max) * 50))}`));
  L.push(`  >  ${R}: ${hist.above}`);
  return L.join('\n');
}

export function opJstegExtract(input, stegjpegJstegVariant, stegjpegOutput, stegjpegShowRaw) {
  const r = readInput(input); if (r.error) return r.error;
  const d = decodeOrMsg(r.bytes); if (d.error) return d.error;
  const variant = stegjpegJstegVariant || 'auto';
  const L = [head('JSteg Extract')];
  if (variant === 'magic' || variant === 'auto') {
    const m = jstegMagic(d.dec, { bitOrder: 'lsb' });
    if (m.magic) {
      L.push('Variant: luminance AC |c|>1, LSB-first bytes, "jsteg" header + 32-bit little-endian length');
      judgedBlock(L, m.data, stegjpegOutput, { proof: m.truncated ? null : '"jsteg" header with a length that fits the image', declared: m.length, available: m.data.length }, stegjpegShowRaw);
      return L.join('\n');
    }
    L.push('"jsteg" header variant: no header in the luminance AC LSB stream.');
  }
  if (variant === 'classic' || variant === 'auto') {
    const c = jstegClassic(d.dec);
    if (c.ok) {
      L.push('Classic variant (every coefficient except 0 and 1, 5-bit width + length header, MSB-first; the format has no magic):');
      judgedBlock(L, c.data, stegjpegOutput, {}, stegjpegShowRaw);
    } else L.push('Classic variant: nothing recoverable (' + c.error + ').');
  }
  return L.join('\n');
}

export function opDctLsb(input, stegjpegComponents, stegjpegCoeffSet, stegjpegOrder, stegjpegBitOrder, stegjpegMaxBytes, stegjpegOutput) {
  const r = readInput(input); if (r.error) return r.error;
  const d = decodeOrMsg(r.bytes); if (d.error) return d.error;
  const maxBytes = parseInt(stegjpegMaxBytes, 10) || 4096;
  const data = dctLsb(d.dec, { components: stegjpegComponents || 'luma', coeffSet: stegjpegCoeffSet || 'not01', order: stegjpegOrder || 'zigzag', bitOrder: stegjpegBitOrder || 'lsb', maxBytes });
  const L = [head('DCT LSB Extract')];
  L.push(`Components: ${stegjpegComponents || 'luma'}, coefficients: ${stegjpegCoeffSet || 'not01'}, order: ${stegjpegOrder || 'zigzag'}, bit order: ${stegjpegBitOrder || 'lsb'}`);
  if (data.length >= maxBytes) L.push(`Output limited to ${maxBytes} bytes by the max-bytes parameter (the image holds more).`);
  const j = judgePayload(data, {});
  L.push(j.status === 'recovered' ? `Content check: ${j.reasons.join('; ')}` : 'Content check: no file signature or text at the start; this raw reader always returns the selected bits, so this is likely not a payload with these settings');
  payloadBlock(L, data, stegjpegOutput);
  return L.join('\n');
}

export function opF5(input, stegjpegPassword, stegjpegOutput, stegjpegShowRaw) {
  const r = readInput(input); if (r.error) return r.error;
  const d = decodeOrMsg(r.bytes); if (d.error) return d.error;
  const pw = stegjpegPassword == null || stegjpegPassword === '' ? 'abc123' : String(stegjpegPassword);
  const res = f5Extract(d.dec, { password: pw });
  const L = [head('F5 Extract')];
  L.push(`Password: ${stegjpegPassword ? '(given)' : 'abc123 (tool default)'}`);
  if (!res.ok) { L.push('Nothing recoverable: ' + res.error); return L.join('\n'); }
  L.push(`Header: matrix code ${res.matrix}, declared length ${res.length} bytes`);
  judgedBlock(L, res.data, stegjpegOutput, { declared: res.length, available: res.data.length, proof: res.headerConsistent && res.complete ? `header consistent (k=${res.k} in 0..7, reserved bits zero, ${res.length} bytes fit ${res.capacityBits} non-zero AC coefficients)` : null }, stegjpegShowRaw);
  return L.join('\n');
}

export function opOutguess(input, stegjpegPassword, stegjpegEcc, stegjpegOutput, stegjpegShowRaw) {
  const r = readInput(input); if (r.error) return r.error;
  const d = decodeOrMsg(r.bytes); if (d.error) return d.error;
  const key = stegjpegPassword == null || stegjpegPassword === '' ? 'Default key' : String(stegjpegPassword);
  const ecc = stegjpegEcc === 'on' ? true : stegjpegEcc === 'off' ? false : 'auto';
  const res = outguessExtract(d.dec, { key, ecc });
  const L = [head('OutGuess Extract')];
  L.push(`Key: ${stegjpegPassword ? '(given)' : '"Default key" (tool default)'}, usable bits ${res.usableBits}`);
  if (!res.ok) { L.push('Nothing recoverable: ' + res.error); return L.join('\n'); }
  L.push(`Header: seed ${res.seed}, length ${res.length}, error correction ${res.ecc ? 'Golay (23,12)' : 'off'}`);
  if (res.note) L.push('Note: ' + res.note);
  judgedBlock(L, res.data, stegjpegOutput, { proof: res.ecc ? 'Golay error-correction decode and its self-describing padding check succeeded' : null }, stegjpegShowRaw);
  return L.join('\n');
}

export function opSteghide(input, stegjpegPassword, stegjpegOutput) {
  const r = readInput(input, 'JPEG/BMP/WAV/AU'); if (r.error) return r.error;
  const res = steghideExtract(r.bytes, stegjpegPassword == null ? '' : String(stegjpegPassword));
  if (!res.found && res.error) return 'Error: ' + res.error;
  const L = [head('Steghide Extract')];
  if (res.carrier) L.push(`Carrier: ${res.carrier}`);
  if (!res.found) { L.push(res.error ? 'Error: ' + res.error : `Nothing found: ${res.reason}.`); return L.join('\n'); }
  L.push(`Encryption: ${res.encryption}${res.encryption !== 'none' ? ' / ' + res.mode : ''}, compressed: ${res.compressed ? 'yes' : 'no'}, checksum: ${res.checksum ? (res.crcOK ? 'CRC32 OK' : 'CRC32 MISMATCH') : 'none'}`);
  if (res.error) { L.push('Error: ' + res.error); return L.join('\n'); }
  L.push(`Embedded file name: ${res.filename || '(none)'}`);
  L.push(`Payload recovered (24-bit header magic matched${res.checksum ? (res.crcOK ? ', CRC32 verified' : ', but CRC32 does NOT match') : ''}${res.compressed ? ', zlib stream decoded' : ''})`);
  payloadBlock(L, res.data, stegjpegOutput);
  return L.join('\n');
}

export async function opSteghideCrack(input, stegjpegWordlist, stegjpegBuiltin, stegjpegOutput) {
  const r = readInput(input, 'JPEG/BMP/WAV/AU'); if (r.error) return r.error;
  const prep = steghideSamples(r.bytes);
  if (!prep.ok) return 'Error: ' + prep.error;
  const useBuiltin = !(stegjpegBuiltin === false || stegjpegBuiltin === 'false');
  const t0 = Date.now();
  const res = await crackSteghideCore(r.bytes, { wordlist: String(stegjpegWordlist || ''), useBuiltin, yield: async () => {} });
  const L = [head('Steghide Password Attack')];
  L.push(`Carrier: ${prep.carrier}, ${res.tried} of ${res.total} passwords tried in ${Date.now() - t0} ms${useBuiltin ? ` (includes ${COMMON_PASSWORDS.length} built-in common passwords)` : ''}`);
  if (!res.found) { L.push('No password in the list matched the steghide header.'); return L.join('\n'); }
  const x = res.result;
  L.push(`Password found: ${JSON.stringify(res.password)}`);
  L.push(`Encryption: ${x.encryption}${x.encryption !== 'none' ? ' / ' + x.mode : ''}`);
  if (res.unsupportedCipher) {
    L.push(`The header matched, but the payload is encrypted with ${x.encryption} (${x.mode}), which this tool cannot decrypt: ${x.error}. Use the password with a tool that supports ${x.encryption}.`);
    return L.join('\n');
  }
  L.push(`Compressed: ${x.compressed ? 'yes' : 'no'}, checksum: ${x.checksum ? (x.crcOK ? 'CRC32 OK' : 'CRC32 MISMATCH') : 'none'}`);
  L.push(`Embedded file name: ${x.filename || '(none)'}`);
  payloadBlock(L, x.data, stegjpegOutput);
  return L.join('\n');
}

export async function opF5Crack(input, stegjpegWordlist, stegjpegBuiltin, stegjpegF5Limit, stegjpegOutput) {
  const r = readInput(input); if (r.error) return r.error;
  const d = decodeOrMsg(r.bytes); if (d.error) return d.error;
  const useBuiltin = !(stegjpegBuiltin === false || stegjpegBuiltin === 'false');
  let words = String(stegjpegWordlist || '').split(/\r?\n/);
  if (useBuiltin) words = words.concat(COMMON_PASSWORDS);
  words = [...new Set(words)];
  const limit = Math.max(1, parseInt(stegjpegF5Limit, 10) || 200);
  const est = f5EstimateCore(r.bytes, Math.min(limit, words.length));
  const L = [head('F5 Password Attack')];
  L.push(`F5 needs a full SHA1PRNG permutation of all ${est.coefficients} coefficients per password: about ${est.msPerCandidate} ms per candidate on this image, ${Math.ceil(est.estimateMs / 1000)} s for ${Math.min(limit, words.length)} candidates.`);
  if (words.length > limit) L.push(`Only the first ${limit} of ${words.length} candidates are tried (candidate limit parameter); raise it to try more.`);
  const res = await crackF5Core(r.bytes, { wordlist: words.slice(0, limit), useBuiltin: false, yield: async () => {} });
  L.push(`${res.tried} candidates tried in ${res.ms} ms.`);
  if (!res.found) { L.push('No candidate produced a consistent F5 header with a plausible payload.'); return L.join('\n'); }
  L.push(`Password found: ${JSON.stringify(res.password)}`);
  L.push(verdictLine(res.plausibility));
  payloadBlock(L, res.result.data, stegjpegOutput);
  return L.join('\n');
}

export async function opOutguessCrack(input, stegjpegWordlist, stegjpegBuiltin, stegjpegOutput) {
  const r = readInput(input); if (r.error) return r.error;
  const d = decodeOrMsg(r.bytes); if (d.error) return d.error;
  const useBuiltin = !(stegjpegBuiltin === false || stegjpegBuiltin === 'false');
  const res = await crackOutguessCore(r.bytes, { wordlist: String(stegjpegWordlist || ''), useBuiltin, yield: async () => {} });
  const L = [head('OutGuess Password Attack')];
  L.push(`${res.tried} of ${res.total} keys tried in ${res.ms} ms${useBuiltin ? ` (includes ${COMMON_PASSWORDS.length} built-in common passwords)` : ''}. Accept test: Golay decode success or a recognisable payload (file signature or text).`);
  if (!res.found) { L.push('No key produced a plausible payload. A binary or encrypted payload without error correction cannot be recognised this way.'); return L.join('\n'); }
  L.push(`Key found: ${JSON.stringify(res.password)}`);
  L.push(verdictLine(res.plausibility));
  payloadBlock(L, res.result.data, stegjpegOutput);
  return L.join('\n');
}

export function opDetect(input) {
  const r = readInput(input); if (r.error) return r.error;
  const res = jpegDetectorsBytes(r.bytes);
  if (!res.ok) return `Error: ${res.error}. Expected a baseline or progressive Huffman-coded JPEG.`;
  const L = [head('JPEG Steganalysis')];
  for (const x of res.results) {
    L.push(`[${x.verdict.toUpperCase()}] ${x.name}`);
    if (typeof x.score === 'number') L.push(`    score ${x.score.toFixed(4)}${x.threshold ? `  (${x.threshold})` : ''}`);
    if (x.detail) L.push('    ' + x.detail);
  }
  L.push('');
  L.push('Chi-square curve (fraction of scan : p):');
  L.push('  ' + res.chiCurve.filter((_, i) => i % 5 === 4 || i === res.chiCurve.length - 1).map((p) => `${(p.fraction * 100).toFixed(0)}%:${p.p.toFixed(2)}`).join('  '));
  L.push('');
  L.push('Verdicts are statistical: "nothing found" does not prove the image is clean (Steghide, OutGuess and light F5 embedding are not reliably detectable by these tests).');
  return L.join('\n');
}

// ---------------------------------------------------------------------------
// catalogue entries
// ---------------------------------------------------------------------------
const CAT = 'stego_tools', CA = 'steganalysis';
export const OPS = [
  { id: 'jpeg_structure_inspect', name: 'JPEG Structure Inspector', category: CAT, func: opInspect, params: [] },
  { id: 'jpeg_dct_coefficients', name: 'JPEG DCT Coefficients', category: CAT, func: opCoefficients, params: ['stegjpegCoefComponent', 'stegjpegCoefBlocks'] },
  { id: 'jpeg_dct_histogram', name: 'JPEG DCT Histogram', category: CA, func: opHistogram, params: ['stegjpegHistRange', 'stegjpegHistFreq'] },
  { id: 'jsteg_extract', name: 'JSteg Extract', category: CAT, func: opJstegExtract, params: ['stegjpegJstegVariant', 'stegjpegOutput', 'stegjpegShowRaw'] },
  { id: 'jpeg_dct_lsb_extract', name: 'JPEG DCT LSB Extract', category: CAT, func: opDctLsb, params: ['stegjpegComponents', 'stegjpegCoeffSet', 'stegjpegOrder', 'stegjpegBitOrder', 'stegjpegMaxBytes', 'stegjpegOutput'] },
  { id: 'f5_extract', name: 'F5 Extract', category: CAT, func: opF5, params: ['stegjpegPassword', 'stegjpegOutput', 'stegjpegShowRaw'] },
  { id: 'outguess_extract', name: 'OutGuess Extract', category: CAT, func: opOutguess, params: ['stegjpegPassword', 'stegjpegEcc', 'stegjpegOutput', 'stegjpegShowRaw'] },
  { id: 'steghide_extract', name: 'Steghide Extract', category: CAT, func: opSteghide, params: ['stegjpegPassword', 'stegjpegOutput'] },
  { id: 'steghide_crack', name: 'Steghide Password Attack', category: CAT, func: opSteghideCrack, params: ['stegjpegWordlist', 'stegjpegBuiltin', 'stegjpegOutput'] },
  { id: 'f5_crack', name: 'F5 Password Attack', category: CAT, func: opF5Crack, params: ['stegjpegWordlist', 'stegjpegBuiltin', 'stegjpegF5Limit', 'stegjpegOutput'] },
  { id: 'outguess_crack', name: 'OutGuess Password Attack', category: CAT, func: opOutguessCrack, params: ['stegjpegWordlist', 'stegjpegBuiltin', 'stegjpegOutput'] },
  { id: 'jpeg_steganalysis', name: 'JPEG Steganalysis', category: CA, func: opDetect, params: [] },
];

const sel = (label, description, options, def) => ({ type: 'select', label, description, default: def, options: options.map((o) => (typeof o === 'string' ? { value: o, label: o } : o)) });
export const PARAMS = {
  stegjpegOutput: sel('Output', 'Format of extracted data', [
    { value: 'auto', label: 'Auto (text when printable, else hex)' }, { value: 'hex', label: 'Hex' }, { value: 'base64', label: 'Base64' },
    { value: 'text', label: 'Text (Latin-1)' }, { value: 'dataurl', label: 'Data URL' }], 'auto'),
  stegjpegPassword: { type: 'string', label: 'Password', description: 'Passphrase or key; empty uses the tool default (F5 "abc123", OutGuess "Default key", Steghide empty)', default: '' },
  stegjpegEcc: sel('Error correction', 'OutGuess -e Golay coding of the message', [{ value: 'auto', label: 'Auto (try both)' }, { value: 'off', label: 'Off' }, { value: 'on', label: 'On' }], 'auto'),
  stegjpegJstegVariant: sel('Variant', 'JSteg format to read', [{ value: 'auto', label: 'Auto (header variant, then classic)' }, { value: 'magic', label: '"jsteg" header (luminance AC)' }, { value: 'classic', label: 'Classic (length header, all coefficients)' }], 'auto'),
  stegjpegComponents: sel('Components', 'Which components to read', [{ value: 'luma', label: 'Luminance only' }, { value: 'all', label: 'All components' }], 'luma'),
  stegjpegCoeffSet: sel('Coefficients', 'Which coefficients carry bits', [{ value: 'not01', label: 'All except 0 and 1' }, { value: 'nonzero', label: 'Non-zero' }, { value: 'ac', label: 'Non-zero AC only' }, { value: 'all', label: 'All (including zeros)' }], 'not01'),
  stegjpegOrder: sel('Order in block', 'Coefficient order inside each 8x8 block', [{ value: 'zigzag', label: 'Zig-zag' }, { value: 'natural', label: 'Natural (row-major)' }], 'zigzag'),
  stegjpegBitOrder: sel('Bit order', 'How bits are packed into bytes', [{ value: 'lsb', label: 'LSB first' }, { value: 'msb', label: 'MSB first' }], 'lsb'),
  stegjpegMaxBytes: { type: 'number', label: 'Max bytes', description: 'Stop after this many output bytes (reported when reached)', default: 4096 },
  stegjpegWordlist: { type: 'text', label: 'Wordlist', description: 'One password per line (tried before the built-in list)', default: '', placeholder: 'password\nletmein\n...' },
  stegjpegF5Limit: { type: 'number', label: 'Candidate limit', description: 'Maximum passwords tried (F5 costs a full permutation per password; the report says when the limit applies)', default: 200 },
  stegjpegShowRaw: { type: 'boolean', label: 'Show implausible data', description: 'Also print bytes that fail the plausibility check (wrong key or no payload)', default: false },
  stegjpegBuiltin: { type: 'boolean', label: 'Built-in list', description: 'Also try the built-in common-password list', default: true },
  stegjpegCoefComponent: { type: 'number', label: 'Component', description: 'Component number to list (1 = luminance)', default: 1 },
  stegjpegCoefBlocks: { type: 'number', label: 'Blocks', description: 'Number of blocks to list; 0 lists all', default: 16 },
  stegjpegHistRange: { type: 'number', label: 'Value range', description: 'Histogram covers -range..range (outside values counted separately)', default: 20 },
  stegjpegHistFreq: { type: 'string', label: 'Frequency', description: '"global" or a natural-order AC index 1-63 (luminance)', default: 'global' },
};

export { markerName };
