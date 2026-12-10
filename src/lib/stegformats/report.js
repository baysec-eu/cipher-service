/**
 * Quick analysers used by the one-click "Run everything" report (pure, worker
 * friendly). Each returns a plain object the report can rank.
 */
import { detectMagic, detectLengthPrefix, printableRatio, FLAG_RE, validatePayload, findFlags } from './sniff.js';
import { lsbExtractBytes } from '../steganography/stegFilters.js';
import { lsbChiData } from '../steganography/steganalysis.js';
import { decodeWavChannels } from './wav.js';
import { findContainerEnd } from './trailing.js';
import { accountedRanges, accountedRole } from './accounted.js';
import { objectsFor } from './structureAudit.js';
import { stringsFromBytes, carveScanBytes } from '../forensics/forensicsOps.js';

function printableView(bytes, n = 96) {
  let s = '';
  for (let i = 0; i < Math.min(n, bytes.length); i++) { const c = bytes[i]; s += c >= 32 && c < 127 ? String.fromCharCode(c) : '.'; }
  return s;
}

/** Ranked LSB sweep over common bit / channel / order / scan combinations (first 16 KB of each stream). */
export function lsbSweep(img, minRun = 8) {
  const CH = { r: 0, g: 1, b: 2, a: 3 };
  let hasAlpha = false;
  for (let i = 3; i < img.data.length; i += 4 * 97) if (img.data[i] !== 255) { hasAlpha = true; break; }
  const orders = ['r', 'g', 'b', 'rgb', 'bgr', ...(hasAlpha ? ['a', 'rgba', 'abgr'] : [])];
  const planeSets = [[0], [1], [2], [3], [0, 1], [1, 0], [0, 1, 2], [0, 1, 2, 3]];
  const hits = [];
  for (const planes of planeSets) for (const order of orders) for (const bitFirst of ['msb', 'lsb']) for (const scan of ['xy', 'yx']) {
    const channels = order.split('').map((c) => CH[c]);
    const cap = Math.floor((img.width * img.height * channels.length * planes.length) / 8);
    const bytes = lsbExtractBytes(img.data, img.width, img.height, { planes, channels, bitFirst, scan, maxBytes: 16384 });
    const magic = detectMagic(bytes);
    const framed = detectLengthPrefix(bytes, cap);
    let run = 0, best = 0;
    for (let i = 0; i < bytes.length; i++) { const c = bytes[i]; if (c === 9 || c === 10 || c === 13 || (c >= 32 && c < 127)) { run++; if (run > best) best = run; } else run = 0; }
    let score = 0, finding = '';
    const lead = String.fromCharCode(...bytes.subarray(0, 140));
    if (magic && !magic.weak) { score = 95; finding = `file signature: ${magic.name}`; }
    else if (/^[A-Za-z0-9_]{1,16}\{[^{}\s]{1,120}\}/.test(lead)) { score = 92; finding = 'flag pattern at the start'; }
    else if (framed) { score = 90; finding = `length-prefixed ${framed.magic ? framed.magic.name : 'text'} (${framed.length} bytes)`; }
    else if (printableRatio(bytes, 64) > 0.95 && best >= minRun) { score = 70; finding = 'readable text from the start'; }
    else if (best >= Math.max(16, minRun * 2)) { score = 40; finding = `printable run of ${best}`; }
    if (score) hits.push({ settings: { planes, order, bitFirst, scan }, label: `b${planes.join('+b')} ${order.toUpperCase()} ${bitFirst} ${scan === 'xy' ? 'rows' : 'cols'}`, score, finding, preview: printableView(framed ? framed.payload : bytes), data: (framed ? framed.payload : bytes).slice(0, 4096) });
  }
  hits.sort((a, b) => b.score - a.score);
  return { hits, tested: planeSets.length * orders.length * 4 };
}

/**
 * Pair-equalisation (chi-square) LSB statistic for one channel of PCM, made
 * meaningful for real recordings:
 *  - silence and digital-zero runs are excluded (only non-silent 1024-sample
 *    windows are tested), so TTS / gated audio is not mistaken for embedding;
 *  - 24-bit (and float) audio is reported as not applicable: the lowest bit of
 *    a natural 24-bit recording is noise, so equalised pairs prove nothing.
 * Returns lsbChiData's fields plus { applicable, note, tested }.
 */
export function audioLsbStat(ints, bits, isFloat) {
  if (isFloat || bits > 16) return { applicable: false, level: 'clean', note: `${isFloat ? 'float' : `${bits}-bit`} audio: the lowest bit of a natural recording is noise, so the pair test cannot separate embedding` };
  // 8-bit PCM: coarse quantisation makes value pairs uneven by nature; no calibrated threshold with zero clean flags.
  if (bits === 8) return { applicable: false, level: 'clean', note: '8-bit audio: the pair statistics are not calibrated for 8-bit PCM (no reliable verdict)' };
  const W = 1024, keep = [];
  for (let s0 = 0; s0 + W <= ints.length; s0 += W) {
    let mx = 0, zeros = 0;
    for (let i = s0; i < s0 + W; i++) { const v = bits === 8 ? ints[i] - 128 : ints[i]; const a = v < 0 ? -v : v; if (a > mx) mx = a; if (a <= 1) zeros++; }
    if (mx > (bits === 8 ? 2 : 32) && zeros < W * 0.5) keep.push(s0);
  }
  if (keep.length < 16) return { applicable: false, level: 'clean', note: 'too little non-silent audio for the test' };
  const src = new Int32Array(keep.length * W);
  keep.forEach((s0, k) => { for (let i = 0; i < W; i++) src[k * W + i] = bits === 8 ? ints[s0 + i] - 128 : ints[s0 + i]; });
  const r = lsbChiData(src, bits === 8 ? 8 : 16);
  // Small-amplitude pair test: LSB replacement evens out the counts of values 2k / 2k+1 near zero
  // relative to the shifted pairs 2k+1 / 2k+2. Calibrated on two clean corpora (16-bit speech and
  // music: ratio >= 0.888); replacement at 50% gives 0.83-0.85, at 100% 0.75-0.77.
  if (bits === 16) {
    const h = new Map(); for (const v of ints) if (v >= -256 && v < 256) h.set(v, (h.get(v) || 0) + 1);
    let d0 = 0, n0 = 0, d1 = 0, n1 = 0;
    for (let k = -128; k < 127; k++) { const a = h.get(2 * k) || 0, b = h.get(2 * k + 1) || 0, c = h.get(2 * k + 2) || 0; if (a + b > 20) { d0 += Math.abs(a - b) / (a + b); n0++; } if (b + c > 20) { d1 += Math.abs(b - c) / (b + c); n1++; } }
    const ratio = n0 >= 30 && n1 >= 30 ? (d0 / n0) / Math.max(1e-6, d1 / n1) : null;
    if (ratio != null && ratio < 0.86 && r.level !== 'detected') return { ...r, level: 'detected', reason: `small-amplitude value pairs are evened out (pair ratio ${ratio.toFixed(3)}; clean recordings stay above 0.88)`, pairRatio: ratio, applicable: true, tested: src.length };
    r.pairRatio = ratio;
  }
  return { ...r, applicable: true, tested: src.length, note: `${keep.length} non-silent windows tested` };
}

export function audioLsbReport(wavBytes) {
  const w = decodeWavChannels(wavBytes);
  return { channels: w.ints.map((ints, c) => { const r = audioLsbStat(ints, w.bits, w.isFloat); return { channel: c, level: r.level, p: r.p, pControl: r.pControl, prefixHit: r.prefixHit, reason: r.reason || r.note, applicable: r.applicable }; }) };
}

/** Data after the end of the container. */
export function trailingReport(bytes) {
  const e = findContainerEnd(bytes);
  if (!e) return { found: false, note: 'container end not determinable' };
  // Secondary images / video trailers the format declares (MPF, Motion Photo) are part of the file.
  const acc = accountedRanges(bytes);
  let end = e.end;
  const accounted = [];
  if (acc.logicalEnd && acc.logicalEnd > end) { for (const r of acc.ranges) if (r.start >= e.end - 2) accounted.push({ offset: r.start, length: r.end - r.start, role: r.role }); end = acc.logicalEnd; }
  const len = bytes.length - end;
  const tail = len > 0 ? bytes.subarray(end) : null;
  // Evidence inputs: a validated file inside the trailing bytes, a flag, entropy and printable share.
  let validated = null, flag = false, ent = 0, printable = 0;
  if (tail) {
    for (const h of carveScanBytes(tail.length > 32 * 1048576 ? tail.subarray(0, 32 * 1048576) : tail)) if (validatePayload(h.type, tail.subarray(h.offset, h.length ? h.offset + h.length : tail.length)).ok) { validated = `${h.type} at ${end + h.offset}`; break; }
    const head = tail.subarray(0, Math.min(tail.length, 1048576));
    flag = findFlags(head, 1).length > 0;
    const f = new Float64Array(256); for (const x of head) f[x]++; for (const c of f) if (c) { const q = c / head.length; ent -= q * Math.log2(q); }
    let pr = 0; for (const x of head) if (x === 9 || x === 10 || x === 13 || (x >= 32 && x < 127)) pr++; printable = pr / head.length;
  }
  return { found: len > 0, format: e.format, offset: end, length: Math.max(0, len), how: e.how, accounted, head: len > 0 ? printableView(tail, 64) : '', data: tail ? bytes.slice(end) : null, magic: tail ? (detectMagic(tail) || {}).name || null : null, validated, flag, entropy: ent, printable };
}

/** Embedded files, split into objects the container accounts for (structure) and unaccounted ones (findings). */
export function carveReport(bytes) {
  const hits = carveScanBytes(bytes);
  const acc = accountedRanges(bytes);
  // Declared objects of audio/video/PNG/RIFF containers (cover art, attachments): an image found where an
  // image is declared is structure. Anything else stays a finding (the structure audit names the mismatch).
  let objs = [];
  if (!(bytes[0] === 0xff && bytes[1] === 0xd8)) { try { objs = objectsFor(bytes).filter((o) => o.end > o.start && o.kind !== 'compressed'); } catch (e) { objs = []; } }
  const found = [], structure = [];
  for (const h of hits) {
    if (h.offset === 0) continue;
    let role = accountedRole(acc, h.offset, h.length || 1, h.type);
    if (!role) {
      const o = objs.find((x) => h.offset >= x.start && h.offset < x.end);
      if (o && ((o.expect && /JPEG|PNG|GIF|WEBP|BMP|TIFF|EXIF/i.test(h.type)) || o.kind === 'object')) role = o.role;
    }
    if (role) structure.push({ ...h, role }); else found.push(h);
  }
  return { found, structure, total: hits.length };
}

/** Strings that look like flags, keys or encoded blobs (only verified patterns are findings). */
export function interestingStrings(bytes) {
  // Whole file in 8 MB chunks (split on a non-printable byte); only hits are kept.
  const list = [];
  let total = 0;
  for (let st = 0; st < bytes.length;) {
    let en = Math.min(bytes.length, st + 8 * 1048576);
    if (en < bytes.length) { let e = en; while (e < bytes.length && e < en + 65536 && bytes[e] >= 0x20 && bytes[e] < 0x7f) e++; en = e; }
    for (const x of stringsFromBytes(bytes.subarray(st, en), 6, 'all')) { total++; if (x.text.length >= 8 && (/[{=:/-]/.test(x.text) || /^[A-Za-z0-9+/]{40,}={0,2}$/.test(x.text))) list.push({ ...x, offset: x.offset + st }); }
    st = en;
  }
  const hits = [];
  const spread = (t) => { const c = new Map(); for (const ch of t) c.set(ch, (c.get(ch) || 0) + 1); return { distinct: c.size, top: Math.max(...c.values()) / t.length }; };
  for (const s of list) {
    const t = s.text;
    const m = FLAG_RE.exec(t);
    if (m) { hits.push({ offset: s.offset, kind: 'flag-like', text: m[0].slice(0, 300) }); continue; }
    if (/-----BEGIN [A-Z ]+-----/.test(t)) { hits.push({ offset: s.offset, kind: 'PEM block', text: t.slice(0, 300) }); continue; }
    if (/^[A-Za-z0-9+/]{40,}={0,2}$/.test(t)) { const sp = spread(t); if (sp.distinct >= 20 && sp.top < 0.2) hits.push({ offset: s.offset, kind: 'long base64', text: t.slice(0, 300) }); continue; }
    if (/(password|passwd|secret|token)\s*[:=]\s*\S{4,}/i.test(t)) hits.push({ offset: s.offset, kind: 'keyword', text: t.slice(0, 300) });
  }
  return { total, hits: hits.slice(0, 200) };
}
