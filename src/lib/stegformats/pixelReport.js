/**
 * Worker-friendly wrappers around the stegpixel library for the one-click
 * report: each takes the original file bytes (or text) and returns a compact,
 * structured-clone-safe summary. Fails cleanly when stegpixel is absent.
 */
import { decodeImageBytes, toRGBA } from '../stegpixel/imageDecode.js';
import { sweep, extractBits } from '../stegpixel/bitExtract.js';
import { carveScanBytes } from '../forensics/forensicsOps.js';
import { detectTools } from '../stegpixel/toolExtractors.js';
import { fusionDetect, wsDetect, THRESHOLDS } from '../stegpixel/detectors.js';
import { pngDataAnomalies, filterByteChannel, transparentRgb, lowBytes16, ihdrRepair, gifReport, paletteAnalysis, bmpStructure, tiffUnreferenced } from '../stegpixel/structure.js';
import { pietAnalyse } from '../stegpixel/piet.js';
import { toolInfo, cfgLabel } from './toolLabels.js';
import { verifiedText, detectLengthPrefix } from './sniff.js';
import { unicodeTagsDecode, vsSmuggleDecode, zeroWidthDecode } from '../security/unicodeStego.js';
import { stegcloakReveal, zeroWidthBrute, snowDecode, baconSweep, acrosticSweep, whitespaceChannels, homoglyphChannel, htmlHiddenText } from '../stegpixel/textStego.js';

const prev = (b, n = 80) => { let s = ''; for (let i = 0; i < Math.min(n, b ? b.length : 0); i++) { const c = b[i]; s += c >= 32 && c < 127 ? String.fromCharCode(c) : '.'; } return s; };
const load = (bytes) => { const img = decodeImageBytes(bytes); img.fileBytes = bytes; return img; };

/** Bit-field sweep (row and column orders, both bit orders, 1-2 bits). */
export function pxSweep(bytes) {
  const img = load(bytes);
  const r = sweep(img, { orders: img.format === 'bmp' ? 'bY,xY,xy' : 'xy,yx', bits: '1,2', prime: false, pixelAlign: false, limit: 256 });
  // The top hit's artefact is the payload itself: an embedded file cut at its own length,
  // or the leading text run, taken from the full stream (the sweep only reads 256 bytes).
  let top = null;
  if (r.results[0]) {
    let full = r.results[0].data;
    try { full = extractBits(img, { ...r.results[0].config, limit: 0, stripTailZeros: false }); } catch (e) { /* keep the sample */ }
    const file = carveScanBytes(full.length > 8 * 1048576 ? full.subarray(0, 8 * 1048576) : full).find((h) => h.offset === 0 && h.length);
    if (file) top = full.slice(0, file.length);
    else { let n = 0; while (n < full.length && (full[n] === 9 || full[n] === 10 || full[n] === 13 || (full[n] >= 32 && full[n] < 127) || full[n] >= 0xc2)) n++; top = n >= 8 ? full.slice(0, n) : r.results[0].data; }
  }
  // Recognised framing (32-bit length prefix, "N:" decimal prefix): also offer the payload alone.
  let payload;
  if (top && top.length > 4) {
    const fr = detectLengthPrefix(top, top.length + 8);
    if (fr && fr.payload && fr.payload.length) payload = fr.payload;
    else { const m = /^(\d{1,9}):/.exec(String.fromCharCode.apply(null, top.subarray(0, 12))); if (m && +m[1] > 0 && m[0].length + +m[1] <= top.length) payload = top.slice(m[0].length, m[0].length + +m[1]); }
  }
  return { total: r.total, hits: r.results.slice(0, 25).map((h, i) => ({ title: cfgLabel(h.title), score: h.score, labels: h.labels, preview: h.text ? h.text.slice(0, 120) : prev(h.data), data: i === 0 ? top : undefined, payload: i === 0 ? payload : undefined, config: h.config })) };
}

/** Headers of known embedding formats. */
export function pxTools(bytes) {
  const img = load(bytes);
  return detectTools(img, bytes).map((f) => ({ tool: toolInfo(f.tool).label, compat: toolInfo(f.tool).title, confidence: f.confidence, length: f.length ?? (f.data ? f.data.length : null), note: f.note || '', preview: f.text ? String(f.text).slice(0, 120) : prev(f.data), data: f.data || null }));
}

/** Fusion (calibrated) and WS payload estimates. */
export function pxDetect(bytes) {
  const img = load(bytes);
  const f = fusionDetect(img, { threshold: THRESHOLDS.fusionCalibrated });
  const w = wsDetect(img);
  return { fusion: f.fusion, fusionThreshold: THRESHOLDS.fusionCalibrated, fusionAbove: f.fusion > THRESHOLDS.fusionCalibrated, estimatedBytes: f.estimatedBytes, ws: w.mean, wsThreshold: THRESHOLDS.ws, wsAbove: w.mean > THRESHOLDS.ws, parts: { primarySets: f.primarySets, samplePairs: f.samplePairs, chiSquare: f.chiSquare, rs: f.rs } };
}

/** Format-level hiding places: PNG data channels, IHDR, alpha, 16-bit, GIF, BMP, TIFF, palette. */
export function pxStructure(bytes) {
  const img = load(bytes);
  const notes = [];
  const out = { format: img.format, notes };
  if (img.format === 'png') {
    const a = pngDataAnomalies(img);
    if (a.idatTail && a.idatTail.length) notes.push(`${a.idatTail.length} bytes after the zlib stream inside IDAT`);
    if (a.extraInflated && a.extraInflated.length) notes.push(`${a.extraInflated.length} extra inflated bytes beyond the image size`);
    if (a.badCrc.length) notes.push(`bad CRC: ${a.badCrc.join(', ')}`);
    try { const fb = filterByteChannel(img); if (fb.histogram.invalid) notes.push(`${fb.histogram.invalid} invalid filter bytes`); if (fb.interpretations[0] && fb.interpretations[0].score >= 60) notes.push(`filter bytes decode as ${fb.interpretations[0].name}: "${prev(fb.interpretations[0].bytes, 40)}"`); } catch { /* interlaced */ }
    try { const r = ihdrRepair(bytes, { bruteForce: false }); if (!r.crcOk || (r.best && (r.best.width !== r.declared.width || r.best.height !== r.declared.height))) notes.push(`IHDR ${r.declared.width}x${r.declared.height} ${r.crcOk ? '' : '(bad CRC) '}- likely ${r.best ? `${r.best.width}x${r.best.height}` : 'unknown'}`); } catch { /* ignore */ }
  }
  // Colour under alpha 0 and differing 16-bit low bytes are normal for many encoders: info only,
  // a finding only when the hidden stream reads as text.
  const info = [];
  out.info = info;
  const asText = (u8) => { let t = ''; for (let i = 0; i < Math.min(u8.length, 4096); i++) t += String.fromCharCode(u8[i]); return t; };
  if (img.hasAlpha) { const t = transparentRgb(img); if (t.suspicious) { const v = verifiedText(asText(t.rgbStream)).ok || verifiedText(asText(t.lsbStream)).ok; (v ? notes : info).push(`${t.withNonZeroRgb} fully transparent pixels hold colour data (${t.distinctColours} colours)${v ? ' that reads as text' : ''}`); } }
  if (img.bitDepth === 16) { const l = lowBytes16(img); if (l.lowEqualsHigh < 0.9) { const v = verifiedText(asText(l.lsbStream)).ok; (v ? notes : info).push(`16-bit low bytes differ from high bytes in ${(100 - l.lowEqualsHigh * 100).toFixed(1)}% of samples${v ? ' and their LSBs read as text' : ' (normal for 16-bit sources)'}`); } }
  if (img.format === 'gif') { const g = gifReport(img); notes.push(...g.notes); if (g.channels[0] && g.channels[0].score >= 60) notes.push(`${g.channels[0].name}: "${prev(g.channels[0].bytes, 40)}"`); }
  if (img.format === 'bmp') notes.push(...bmpStructure(img, bytes).notes);
  if (img.format === 'tiff') { const t = tiffUnreferenced(bytes); if (t.gaps.length) notes.push(`${t.gaps.length} unreferenced region(s) totalling ${t.gaps.reduce((s, g) => s + g.length, 0)} bytes`); }
  if (img.colorType === 'palette') { const p = paletteAnalysis(img); if (!p.error && p.notes) notes.push(...p.notes); }
  return out;
}

/** Piet program check. */
export function pxPiet(bytes) {
  const a = pietAnalyse(load(bytes));
  return { likelyPiet: a.likelyPiet, codelSize: a.codelSize, coloursUsed: a.coloursUsed, pietFraction: a.pietFraction };
}

/** The eight text decoders, best candidate of each. */
export function txDecoders(text) {
  const t = String(text);
  const rows = [];
  const add = (name, score, value) => rows.push({ name, score: Math.max(0, Math.round(score || 0)), value: value == null ? '' : String(value).slice(0, 200) });
  // The plain invisible-character channels the workspace already shows (tags, variation selectors, zero-width binary).
  try { const v = unicodeTagsDecode(t); if (v && v.trim()) add('Unicode tag characters', 40, v); } catch { /* none */ }
  try { const v = vsSmuggleDecode(t); if (v && v.replace(/\0/g, '').trim()) add('Variation selectors', 40, v); } catch { /* none */ }
  try { const v = zeroWidthDecode(t); if (v && v.trim() && !/^Error/.test(v)) add('Zero-width binary', 40, v); } catch { /* none */ }
  try { const r = stegcloakReveal(t); if (!r.error || /password/.test(r.error)) add('Encrypted zero-width container', r.error ? 60 : 95, r.error || r.text); } catch { /* none */ }
  try { const r = zeroWidthBrute(t, { top: 3 }); if (r.results && r.results[0]) add('Zero-width brute force', r.results[0].score, r.results[0].text); } catch { /* none */ }
  try { const r = snowDecode(t); if (!r.error && r.candidates[0]) add('Trailing-whitespace (3-bit groups)', r.candidates[0].score, r.candidates[0].text); } catch { /* none */ }
  try { const r = baconSweep(t); if (r[0]) add('Bacon cipher', r[0].score, `${r[0].carrier}: ${r[0].text}`); } catch { /* none */ }
  try { const r = acrosticSweep(t); if (r[0]) add('Acrostic / null cipher', r[0].score, `${r[0].position}: ${r[0].text}`); } catch { /* none */ }
  try { const r = whitespaceChannels(t); if (r[0]) add('Whitespace channels', r[0].score, `${r[0].channel}: ${r[0].text ?? ''}`); } catch { /* none */ }
  try { const r = homoglyphChannel(t); if (r.candidates && r.candidates[0]) add('Homoglyph substitutions', r.candidates[0].score, `${r.substitutions.length} substitutions: ${r.candidates[0].text ?? ''}`); } catch { /* none */ }
  if (/<[a-z!][^>]*>/i.test(t)) try { const r = htmlHiddenText(t); const list = (r && r.candidates) || []; if (list.length) add('Hidden HTML / CSS text', 70, list.map((x) => `${x.reason}: ${x.text}`).slice(0, 3).join(' | ')); } catch { /* none */ }
  // Verified decodes (flag format, dictionary text) are findings; heuristic sweeps stay below.
  for (const r of rows) { const v = verifiedText(r.value); r.verified = v.ok; r.why = v.why; r.score = v.ok ? (v.why === 'flag format' ? 95 : 85) : Math.min(30, r.score); }
  rows.sort((a, b) => b.score - a.score);
  return rows;
}

export { toRGBA };
