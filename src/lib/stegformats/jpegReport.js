/**
 * DCT-domain extraction helpers shared by the view and the one-click report
 * (pure, worker friendly): run every scheme of the stegjpeg library and rank
 * the results by whether the payload parses.
 */
import { extractWith, crackSteghide, crackF5, crackOutguess, inspectJpeg, jpegDetectors } from '../stegjpeg/ops.js';
import { detectMagic, printableRatio } from './sniff.js';
import { accountedRanges } from './accounted.js';
import { objectsFor } from './structureAudit.js';

/** Schemes by the names analysts know (label); desc is the secondary, descriptive text. */
export const JPEG_SCHEMES = [
  { id: 'jsteg_magic', label: 'JSteg (Go, "jsteg" header)', desc: 'Sequential DCT LSB with "jsteg" header', tool: 'jsteg (Go)', password: false },
  { id: 'jsteg', label: 'JSteg (classic)', desc: 'Sequential DCT LSB, length header', tool: 'JSteg (classic)', password: false },
  { id: 'f5', label: 'F5', desc: 'Permuted DCT LSB with matrix encoding', tool: 'F5', password: true },
  { id: 'outguess', label: 'OutGuess', desc: 'Seeded DCT LSB with error correction', tool: 'OutGuess', password: true },
  { id: 'steghide', label: 'Steghide', desc: 'Graph-based sample exchange', tool: 'Steghide', password: true },
  { id: 'dct_lsb', label: 'Raw DCT LSB', desc: 'Raw DCT LSB stream', tool: 'generic', password: false },
];

/** File-name slug per scheme. */
export const SCHEME_SLUG = { jsteg_magic: 'jsteg_header', jsteg: 'jsteg', f5: 'f5', outguess: 'outguess', steghide: 'steghide', dct_lsb: 'raw_dct' };

export function optsFor(scheme, password) {
  if (password == null || password === '') return {};
  if (scheme === 'outguess') return { key: password };
  return { password };
}

/** Score an extraction result: parsed payload > text > anything. */
export function rankPayload(scheme, r) {
  if (!r) return { score: 0, why: 'nothing' };
  // Library verdict when present: recovered = Hit, implausible = withheld detail, none = nothing.
  const pl = r.plausibility || (r.result && r.result.plausibility);
  if (pl && pl.status) {
    if (pl.status === 'recovered') return { score: r.filename ? 98 : 92, why: `payload recovered (${(pl.reasons || []).join(', ')})`, plausible: true };
    if (pl.status === 'implausible') return { score: 15, why: `data present but implausible (${(pl.reasons || []).join(', ')})`, implausible: true };
    return { score: 0, why: 'nothing recoverable' };
  }
  const ok = scheme === 'steghide' ? r.found && !r.error : r.ok !== false && r.data && r.data.length;
  if (!ok) return { score: 0, why: r.error || r.reason || 'nothing recoverable' };
  const d = r.data || new Uint8Array(0);
  const magic = detectMagic(d);
  if (r.filename) return { score: 98, why: `embedded file "${r.filename}"${r.crcOK === false ? ' (CRC mismatch)' : ''}`, magic: magic && magic.name };
  if (r.magic || (scheme === 'jsteg_magic' && r.magic)) return { score: 95, why: '"jsteg" header', magic: magic && magic.name };
  if (magic && !magic.weak) return { score: 90, why: `file signature: ${magic.name}`, magic: magic.name };
  if (printableRatio(d, Math.min(d.length, 256)) > 0.95 && d.length >= 4) return { score: scheme === 'dct_lsb' ? 50 : 80, why: 'readable text' };
  if (scheme === 'f5' && r.complete) return { score: 30, why: 'complete F5 length header, payload not readable' };
  return { score: scheme === 'dct_lsb' || scheme === 'jsteg' ? 0 : 10, why: 'bytes without structure' };
}

/** Printable preview of a recovered payload (for report headlines). */
export function payloadPreview(d, n = 80) {
  if (!d || !d.length) return '';
  let t; try { t = new TextDecoder('utf-8', { fatal: true }).decode(d.subarray(0, Math.min(d.length, 400))); } catch (e) { t = Array.from(d.subarray(0, n), (c) => (c >= 32 && c < 127 ? String.fromCharCode(c) : '.')).join(''); }
  return t.replace(/\s+/g, ' ').trim().slice(0, n);
}

/** Every scheme with the empty password (tool defaults); returns ranked rows. */
export function jpegTryAllEmpty(bytes) {
  const rows = [];
  for (const s of JPEG_SCHEMES) {
    let r;
    try { r = extractWith(s.id, bytes, s.id === 'dct_lsb' ? { maxBytes: 4096 } : {}); } catch (e) { r = { ok: false, error: e.message }; }
    const rank = rankPayload(s.id, r);
    rows.push({ scheme: s.id, label: s.label, tool: s.tool, password: '', ...rank, length: r && r.data ? r.data.length : 0, data: rank.score >= 80 && r && r.data ? r.data : null, filename: r && r.filename });
  }
  rows.sort((a, b) => b.score - a.score);
  for (const r of rows) if (r.data && r.score >= 80) r.preview = payloadPreview(r.data);
  return rows;
}

/** Report entry: empty-password extraction plus, when a list is supplied, the steghide wordlist attack. */
export async function jpegReportExtract(bytes, words) {
  const rows = jpegTryAllEmpty(bytes);
  const list = Array.isArray(words) ? words.filter((w) => w !== '') : [];
  if (list.length) {
    // Matrix-encoding attempts are slow (one decode per candidate): the report tries the first 20.
    for (const [fn, sid, label, tool, cap] of [[crackOutguess, 'outguess', 'OutGuess', 'OutGuess', 2000], [crackF5, 'f5', 'F5', 'F5', 20]]) {
      try {
        const c = await fn(bytes, { wordlist: list.slice(0, cap) });
        if (c && c.found) rows.unshift({ scheme: sid, label, tool, password: c.password, score: 95, why: `payload recovered (${((c.plausibility && c.plausibility.reasons) || []).join(', ')})`, length: c.result && c.result.data ? c.result.data.length : 0, data: c.result && c.result.data });
      } catch (e) { /* not this scheme */ }
    }
    try {
      const c = await crackSteghide(bytes, { wordlist: list, useBuiltin: false });
      if (c.found) {
        const rank = rankPayload('steghide', c.result);
        rows.unshift({ scheme: 'steghide', label: 'Steghide', tool: 'Steghide', password: c.password, ...rank, score: Math.max(rank.score, 96), length: c.result.data ? c.result.data.length : 0, data: c.result.data || null, filename: c.result.filename });
      }
    } catch (e) { /* not a steghide carrier */ }
  }
  for (const r of rows) if (r.data && r.score >= 80 && !r.preview) r.preview = payloadPreview(r.data);
  rows.sort((a, b) => b.score - a.score);
  return rows;
}

/** Structure summary for the report. */
export function jpegStructureSummary(bytes) {
  const s = inspectJpeg(bytes);
  const notes = [];
  // Secondary images / video declared by the file (MPF, Motion Photo) are structure, not trailing data.
  const acc = accountedRanges(bytes);
  const info0 = [];
  if (s.trailing && s.trailing.length) {
    const realEnd = acc.logicalEnd || (s.trailing.offset || 0);
    const extra = bytes.length - Math.max(realEnd, s.trailing.offset || 0);
    if (extra > 0) notes.push(`${extra} bytes after the end of the file's declared content`);
    if (acc.logicalEnd && acc.logicalEnd > (s.trailing.offset || 0)) info0.push(acc.ranges.filter((r) => r.start >= (s.trailing.offset || 0) - 2).map((r) => r.role).join('; '));
  }
  if (s.gaps && s.gaps.length) notes.push(`${s.gaps.length} gap(s) between segments (${s.gaps.reduce((a, g) => a + (g.length || 0), 0)} bytes)`);
  if (s.comments.length) notes.push(`comment: "${s.comments.map((c) => c.text).join(' | ').slice(0, 80)}"`);
  // Unrecognised vendor APP segments are common; only large or high-entropy ones are notable.
  const ent = (o, n) => { const f = new Float64Array(256); for (let i = o; i < o + n && i < bytes.length; i++) f[bytes[i]]++; let e = 0; for (const c of f) if (c) { const q = c / n; e -= q * Math.log2(q); } return e; };
  const unk = s.app.filter((a) => !a.kind || /unknown/i.test(a.kind));
  const big = unk.filter((a) => (a.length || 0) > 4096 || ((a.length || 0) >= 256 && ent(a.dataOffset || a.offset + 4, Math.min(a.length || 0, 65536)) > 7.5));
  if (big.length) notes.push(`${big.length} unrecognised APP segment(s) with a large or high-entropy payload`);
  const info = [...info0, ...(unk.length > big.length ? [`${unk.length - big.length} unrecognised APP segment(s) (vendor data)`] : [])];
  const q = s.quantTables.map((t) => t.estimatedQuality).filter((v) => v != null);
  return { notes, info, quality: q.length ? q[0] : null, frame: s.frame ? `${s.frame.width} x ${s.frame.height} ${s.frame.progressive ? 'progressive' : 'baseline'} ${s.frame.chromaSubsampling}` : null };
}

export { jpegDetectors };

/**
 * Every JPEG embedded in the file (EXIF thumbnail, MPF secondary images, cover art, attached pictures)
 * gets the same DCT extraction (empty password, first 50 list entries) and the chi-square detector.
 * Returns [{ role, offset, length, top, chi }].
 */
export async function embeddedJpegReport(bytes, words) {
  const b = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  let objs = []; try { objs = objectsFor(b); } catch (e) { objs = []; }
  const out = [];
  for (const o of objs.filter((x) => x.expect && x.end - x.start >= 1024 && b[x.start] === 0xff && b[x.start + 1] === 0xd8).slice(0, 8)) {
    const sub = b.slice(o.start, o.end);
    let top = null, chi = null;
    try { const rows = await jpegReportExtract(sub, Array.isArray(words) ? words.slice(0, 51) : words); top = rows[0] && rows[0].score >= 30 ? rows[0] : null; } catch (e) { top = null; }
    try { const d = jpegDetectors(sub); chi = (d.results || []).find((x) => x.verdict === 'likely' && /chi_square|jsteg_pairs/.test(x.id)) || null; } catch (e) { chi = null; }
    out.push({ role: o.role, offset: o.start, length: o.end - o.start, top, chi: chi ? { name: chi.name, detail: chi.detail } : null });
  }
  return out;
}

/** Graph-based sample exchange on its non-JPEG carriers (BMP, WAV, AU): empty password, then the list. */
export async function graphExchangeReport(bytes, words) {
  let r;
  try { r = extractWith('steghide', bytes, {}); } catch (e) { r = { ok: false, error: e.message }; }
  const first = rankPayload('steghide', r);
  if (first.score >= 80) return { found: true, password: '', why: first.why, data: r.data, filename: r.filename, preview: payloadPreview(r.data) };
  const list = Array.isArray(words) ? words.filter((w) => w !== '') : [];
  if (list.length) {
    try {
      const c = await crackSteghide(bytes, { wordlist: list, useBuiltin: false });
      if (c && c.found) return { found: true, password: c.password, why: rankPayload('steghide', { ...c.result, plausibility: c.plausibility }).why, data: c.result.data, filename: c.result.filename, preview: payloadPreview(c.result.data) };
      if (c && c.ok === false) return { found: false, unsupported: c.error };
    } catch (e) { return { found: false, unsupported: e.message }; }
  }
  return { found: false, tried: list.length + 1, note: r && r.error ? r.error : first.why };
}
