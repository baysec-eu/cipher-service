/**
 * Structured JPEG inspector built on walkJpeg: markers with offsets and sizes,
 * quantisation tables with an estimated quality, Huffman tables, comments, APPn
 * segments (JFIF, EXIF, ICC, XMP, Adobe, MPF, FLIR, unknown ones dumped),
 * thumbnails, gaps and bytes between segments, data after EOI, sampling factors
 * and the progressive scan script.
 *
 * inspectJpegStruct(bytes) returns a plain object (for the Binary view).
 * inspectJpeg(input) returns a readable multi-line string report.
 */

import { walkJpeg, markerName } from './jpegDecode.js';
import { toBytes, bytesToHex } from '../binary/binUtils.js';

// Standard Annex K luminance / chrominance quantisation tables, listed in zig-zag order (as in the
// standard's tables); STD_LUM / STD_CHR below are the same tables in natural (row-major) order, which is
// what callers pass (walkJpeg's q.natural).
const STD_LUM_ZZ = [
  16, 11, 12, 14, 12, 10, 16, 14, 13, 14, 18, 17, 16, 19, 24, 40,
  26, 24, 22, 22, 24, 49, 35, 37, 29, 40, 58, 51, 61, 60, 57, 51,
  56, 55, 64, 72, 92, 78, 64, 68, 87, 69, 55, 56, 80, 109, 81, 87,
  95, 98, 103, 104, 103, 62, 77, 113, 121, 112, 100, 120, 92, 101, 103, 99,
];
const STD_CHR_ZZ = [
  17, 18, 18, 24, 21, 24, 47, 26, 26, 47, 99, 66, 56, 66, 99, 99,
  99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99,
  99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99,
  99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99,
];
// natural index of the k-th zig-zag coefficient
const ZIGZAG = [0, 1, 8, 16, 9, 2, 3, 10, 17, 24, 32, 25, 18, 11, 4, 5, 12, 19, 26, 33, 40, 48, 41, 34, 27, 20, 13, 6, 7, 14, 21, 28,
  35, 42, 49, 56, 57, 50, 43, 36, 29, 22, 15, 23, 30, 37, 44, 51, 58, 59, 52, 45, 38, 31, 39, 46, 53, 60, 61, 54, 47, 55, 62, 63];
const toNatural = (zz) => { const n = new Array(64); for (let k = 0; k < 64; k++) n[ZIGZAG[k]] = zz[k]; return n; };
const STD_LUM = toNatural(STD_LUM_ZZ);
const STD_CHR = toNatural(STD_CHR_ZZ);

/** IJG (libjpeg) table for a quality factor: standard table scaled, baseline clamp 1..255. */
function ijgScaled(std, q) {
  const s = q < 50 ? Math.floor(5000 / q) : 200 - 2 * q;
  return std.map((v) => Math.min(255, Math.max(1, Math.floor((v * s + 50) / 100))));
}

/**
 * IJG quality factor of a natural-order quantisation table. An exact match with a libjpeg-scaled standard
 * table gives { quality, approximate: false }; otherwise the per-cell median estimate (ImageMagick-style)
 * with approximate: true.
 */
export function estimateQuality(naturalTable, isChroma) {
  const std = isChroma ? STD_CHR : STD_LUM;
  for (let q = 1; q <= 100; q++) { const t = ijgScaled(std, q); let ok = true; for (let i = 0; i < 64 && ok; i++) if (t[i] !== naturalTable[i]) ok = false; if (ok) return { quality: q, approximate: false }; }
  const ratios = [];
  for (let i = 0; i < 64; i++) {
    if (!std[i]) continue;
    const scale = (naturalTable[i] * 100) / std[i];
    ratios.push(scale <= 100 ? (200 - scale) / 2 : 5000 / scale);
  }
  if (!ratios.length) return { quality: null, approximate: true };
  ratios.sort((a, b) => a - b);
  const q = Math.max(1, Math.min(100, Math.round(ratios[ratios.length >> 1])));
  return { quality: q, approximate: true };
}

function isStandardTable(naturalTable, isChroma) {
  const std = isChroma ? STD_CHR : STD_LUM;
  for (let q = 1; q <= 100; q++) { const t = ijgScaled(std, q); let ok = true; for (let i = 0; i < 64 && ok; i++) if (t[i] !== naturalTable[i]) ok = false; if (ok) return true; }
  return false;
}

// APPn identification ------------------------------------------------------
function ascii(bytes, n) {
  let s = '';
  for (let i = 0; i < Math.min(n, bytes.length); i++) { const c = bytes[i]; s += (c >= 32 && c < 127) ? String.fromCharCode(c) : ''; }
  return s;
}

function sig(bytes, str) {
  if (bytes.length < str.length) return false;
  for (let i = 0; i < str.length; i++) if (bytes[i] !== str.charCodeAt(i)) return false;
  return true;
}

export function identifyApp(app) {
  const b = app.bytes;
  const n = app.n;
  const head = ascii(b, 32);
  const tag = (name, extra) => ({ kind: name, ...extra });
  if (n === 0) {
    if (sig(b, 'JFIF\0')) {
      const o = 5;
      const unit = b[o + 2];
      return tag('JFIF', {
        version: b.length > o + 1 ? `${b[o]}.${String(b[o + 1]).padStart(2, '0')}` : '?',
        densityUnit: unit === 0 ? 'aspect ratio' : unit === 1 ? 'dpi' : unit === 2 ? 'dpcm' : String(unit),
        xDensity: (b[o + 3] << 8) | b[o + 4], yDensity: (b[o + 5] << 8) | b[o + 6],
        thumbW: b[o + 7], thumbH: b[o + 8],
        thumbnail: (b[o + 7] && b[o + 8]) ? { offset: app.dataOffset + o + 9, width: b[o + 7], height: b[o + 8], length: b[o + 7] * b[o + 8] * 3, format: 'RGB' } : null,
      });
    }
    if (sig(b, 'JFXX')) return tag('JFIF extension (JFXX)', { thumbnailFormat: b[5] === 0x10 ? 'JPEG' : b[5] === 0x11 ? 'palette' : b[5] === 0x13 ? 'RGB' : 'unknown' });
    return tag('APP0 (unknown)', {});
  }
  if (n === 1) {
    if (sig(b, 'Exif\0')) return tag('EXIF', { tiffOffset: app.dataOffset + 6, byteOrder: ascii(b.subarray(6, 8), 2) });
    if (sig(b, 'http://ns.adobe.com/xap') || head.includes('<x:xmpmeta') || sig(b, 'http://ns.adobe.com/xmp')) return tag('XMP', {});
    return tag('APP1 (unknown)', {});
  }
  if (n === 2) {
    if (sig(b, 'ICC_PROFILE\0')) return tag('ICC profile', { chunk: b[12], chunks: b[13] });
    if (sig(b, 'MPF\0')) return tag('MPF (multi-picture)', { tiffOffset: app.dataOffset + 4 });
    return tag('APP2 (unknown)', {});
  }
  if (n === 13 && (sig(b, 'Photoshop 3.0') || sig(b, '8BIM'))) return tag('Photoshop IRB (IPTC)', {});
  if (n === 14 && sig(b, 'Adobe')) {
    return tag('Adobe', { version: (b[5] << 8) | b[6], transform: b[11], transformName: b[11] === 0 ? 'unknown/RGB or CMYK' : b[11] === 1 ? 'YCbCr' : b[11] === 2 ? 'YCCK' : String(b[11]) });
  }
  if (n === 1 && sig(b, 'FLIR')) return tag('FLIR thermal', {});
  if (sig(b, 'FPXR')) return tag('FlashPix (FPXR)', {});
  return tag(`APP${n} (unknown)`, { signature: head.slice(0, 16) });
}

export function inspectJpegStruct(bytes) {
  const w = walkJpeg(bytes, { decode: false });
  const out = {
    ok: w.ok, size: w.size, firstSOI: w.firstSOI, unsupported: w.unsupported, warnings: w.warnings,
    markers: w.segments.map((s) => ({ offset: s.offset, marker: s.marker, name: s.name, length: s.length, dataOffset: s.dataOffset, dataLength: s.dataLength })),
    frame: null, scans: [], quantTables: [], huffmanTables: [], comments: [], app: [], thumbnails: [],
    restartInterval: w.restartInterval, restartIntervals: w.restartIntervals, gaps: w.gaps,
    eoiOffset: w.eoiOffset, trailing: w.trailing, progressiveScanScript: null,
  };
  if (w.frame) {
    const f = w.frame;
    out.frame = {
      type: f.type, marker: f.marker, offset: f.offset, precision: f.precision, width: f.width, height: f.height,
      progressive: f.progressive, arithmetic: f.arithmetic, lossless: f.lossless, hierarchical: f.hierarchical,
      components: f.components.map((c) => ({ id: c.id, samplingH: c.h, samplingV: c.v, quantTableId: c.tq })),
      hmax: f.hmax, vmax: f.vmax,
      chromaSubsampling: subsamplingName(f),
    };
  }
  for (const q of w.qtables) {
    const isChroma = q.id !== 0;
    const est = estimateQuality(q.natural, isChroma);
    out.quantTables.push({
      id: q.id, precision: q.precision, segmentOffset: q.segmentOffset, zigzag: q.zigzag, natural: q.natural,
      estimatedQuality: est.quality, qualityApproximate: est.approximate,
      standardTable: isStandardTable(q.natural, isChroma) ? (isChroma ? 'chrominance' : 'luminance') : null,
    });
  }
  for (const h of w.htables) out.huffmanTables.push({ class: h.cls, id: h.id, segmentOffset: h.segmentOffset, codeCounts: h.counts, symbolCount: h.symbols.length });
  for (const c of w.comments) out.comments.push({ offset: c.offset, length: c.length, text: safeText(c.bytes), hex: c.length <= 64 ? bytesToHex(c.bytes) : null });
  for (const a of w.app) {
    const id = identifyApp(a);
    out.app.push({ offset: a.offset, n: a.n, length: a.length, dataOffset: a.dataOffset, ...id });
    if (id.thumbnail) out.thumbnails.push({ source: 'JFIF', ...id.thumbnail });
    if (id.kind === 'EXIF') {
      const t = findExifThumbnail(a);
      if (t) out.thumbnails.push({ source: 'EXIF', ...t });
    }
  }
  out.scans = w.scans.map((s) => ({
    offset: s.offset, headerLength: s.headerLength, dataOffset: s.dataOffset, dataLength: s.dataLength,
    components: s.components, Ss: s.Ss, Se: s.Se, Ah: s.Ah, Al: s.Al, restartMarkers: s.restartMarkers,
  }));
  if (w.frame && w.frame.progressive) {
    out.progressiveScanScript = w.scans.map((s) => ({
      components: s.components.map((c) => c.id), Ss: s.Ss, Se: s.Se, Ah: s.Ah, Al: s.Al,
      band: s.Ss === 0 && s.Se === 0 ? 'DC' : `AC ${s.Ss}-${s.Se}`, pass: s.Ah === 0 ? 'first' : 'refine',
    }));
  }
  return out;
}

function subsamplingName(f) {
  if (f.components.length < 3) return f.components.length === 1 ? 'grayscale' : `${f.components.length} components`;
  const y = f.components[0];
  if (y.h === 1 && y.v === 1) return '4:4:4';
  if (y.h === 2 && y.v === 1) return '4:2:2';
  if (y.h === 2 && y.v === 2) return '4:2:0';
  if (y.h === 1 && y.v === 2) return '4:4:0';
  if (y.h === 4 && y.v === 1) return '4:1:1';
  return `${y.h}x${y.v} luma sampling`;
}

function safeText(bytes) {
  let s = '';
  for (let i = 0; i < bytes.length; i++) {
    const c = bytes[i];
    if (c === 9 || c === 10 || c === 13 || (c >= 32 && c < 127)) s += String.fromCharCode(c);
    else s += '.';
  }
  return s;
}

// Find the EXIF IFD1 JPEG thumbnail (very small TIFF walk, bounds-checked).
function findExifThumbnail(app) {
  try {
    const b = app.bytes;
    if (!sig(b, 'Exif\0')) return null;
    const tiff = 6;
    const le = b[tiff] === 0x49;
    const r16 = (o) => le ? b[o] | (b[o + 1] << 8) : (b[o] << 8) | b[o + 1];
    const r32 = (o) => le ? (b[o] | (b[o + 1] << 8) | (b[o + 2] << 16) | (b[o + 3] << 24)) >>> 0 : ((b[o] << 24) | (b[o + 1] << 16) | (b[o + 2] << 8) | b[o + 3]) >>> 0;
    let ifd0 = tiff + r32(tiff + 4);
    if (ifd0 + 2 > b.length) return null;
    const n0 = r16(ifd0);
    const next = ifd0 + 2 + n0 * 12;
    if (next + 4 > b.length) return null;
    const ifd1off = r32(next);
    if (!ifd1off) return null;
    const ifd1 = tiff + ifd1off;
    if (ifd1 + 2 > b.length) return null;
    const n1 = r16(ifd1);
    let off = 0, len = 0, fmt = 'unknown';
    for (let i = 0; i < n1; i++) {
      const e = ifd1 + 2 + i * 12;
      if (e + 12 > b.length) break;
      const tagId = r16(e);
      if (tagId === 0x0201) off = r32(e + 8);
      else if (tagId === 0x0202) len = r32(e + 8);
      else if (tagId === 0x0103) { const c = r16(e + 8); fmt = c === 6 ? 'JPEG' : c === 1 ? 'uncompressed' : 'compression ' + c; }
    }
    if (off && len) return { offset: app.dataOffset + tiff + off, length: len, format: fmt };
    return null;
  } catch { return null; }
}

// --- text report ----------------------------------------------------------
export function inspectJpeg(input) {
  let bytes;
  try { bytes = toBytes(input); } catch { return 'Error: could not read input bytes (expected hex, base64 or a data URL).'; }
  if (!bytes || bytes.length < 4) return 'Error: input is too short to be a JPEG (need at least an SOI marker FF D8).';
  const s = inspectJpegStruct(bytes);
  if (s.firstSOI < 0) return 'Error: no JPEG SOI marker (FF D8 FF) found in the first 64 KiB; expected JPEG file bytes as hex, base64 or a data URL.';
  const L = [];
  L.push('JPEG Structure Inspection');
  L.push('='.repeat(60));
  L.push(`File size: ${s.size} bytes`);
  if (s.firstSOI > 0) L.push(`SOI at offset ${s.firstSOI} (${s.firstSOI} bytes of leading data)`);
  if (!s.ok) L.push('No JPEG frame header found.');
  if (s.unsupported) L.push(`Note: ${s.unsupported}`);
  L.push('');

  if (s.frame) {
    const f = s.frame;
    L.push(`Frame: ${f.type}  (${markerName(f.marker)} at 0x${f.offset.toString(16)})`);
    L.push(`  Dimensions: ${f.width} x ${f.height}, ${f.precision}-bit`);
    L.push(`  Mode: ${f.progressive ? 'progressive' : 'sequential'}${f.arithmetic ? ', arithmetic' : ''}${f.lossless ? ', lossless' : ''}`);
    L.push(`  Chroma subsampling: ${f.chromaSubsampling}`);
    L.push(`  Components (${f.components.length}):`);
    for (const c of f.components) L.push(`    id ${c.id}: sampling ${c.samplingH}x${c.samplingV}, quant table ${c.quantTableId}`);
    L.push('');
  }

  L.push(`Markers (${s.markers.length}):`);
  for (const m of s.markers) {
    if (m.name === 'fill') { L.push(`  0x${hex(m.offset)}  fill (${m.length} x 0xFF)`); continue; }
    L.push(`  0x${hex(m.offset)}  ${m.name.padEnd(6)} length ${m.length}${m.dataLength ? `, payload ${m.dataLength}` : ''}`);
  }
  L.push('');

  if (s.quantTables.length) {
    L.push('Quantisation tables:');
    for (const q of s.quantTables) {
      const qa = q.estimatedQuality == null ? 'n/a' : `~${q.estimatedQuality}${q.qualityApproximate ? ' (approx)' : ''}`;
      L.push(`  Table ${q.id} (${q.precision}-bit) at 0x${hex(q.segmentOffset)}: estimated quality ${qa}${q.standardTable ? `, standard ${q.standardTable} table` : ''}`);
      for (let r = 0; r < 8; r++) L.push('    ' + q.natural.slice(r * 8, r * 8 + 8).map((v) => String(v).padStart(4)).join(''));
    }
    L.push('');
  }

  if (s.huffmanTables.length) {
    L.push('Huffman tables:');
    for (const h of s.huffmanTables) L.push(`  ${h.class} table ${h.id} at 0x${hex(h.segmentOffset)}: ${h.symbolCount} symbols, code lengths [${h.codeCounts.join(',')}]`);
    L.push('');
  }

  if (s.restartIntervals.length) { L.push(`Restart interval: ${s.restartInterval} MCU` + (s.restartIntervals.length > 1 ? ` (${s.restartIntervals.length} DRI markers)` : '')); L.push(''); }

  if (s.scans.length) {
    L.push(`Scans (${s.scans.length}):`);
    for (const sc of s.scans) {
      const comps = sc.components.map((c) => `c${c.id}(DC${c.td}/AC${c.ta})`).join(' ');
      L.push(`  0x${hex(sc.offset)}  ${comps}  spectral ${sc.Ss}-${sc.Se}  Ah/Al ${sc.Ah}/${sc.Al}  data ${sc.dataLength} bytes${sc.restartMarkers ? `, ${sc.restartMarkers} RST` : ''}`);
    }
    L.push('');
  }

  if (s.progressiveScanScript) {
    L.push('Progressive scan script:');
    s.progressiveScanScript.forEach((p, i) => L.push(`  ${String(i).padStart(2)}: components [${p.components.join(',')}]  ${p.band}  ${p.pass}  (Ah${p.Ah === undefined ? '' : ''} Ss=${p.Ss} Se=${p.Se} Ah=${p.Ah} Al=${p.Al})`));
    L.push('');
  }

  for (const a of s.app) {
    L.push(`APP${a.n} at 0x${hex(a.offset)} (${a.length} bytes): ${a.kind}`);
    for (const k of Object.keys(a)) {
      if (['offset', 'n', 'length', 'dataOffset', 'kind', 'thumbnail', 'tiffOffset'].includes(k)) continue;
      if (a[k] != null && typeof a[k] !== 'object') L.push(`    ${k}: ${a[k]}`);
    }
  }
  if (s.app.length) L.push('');

  if (s.thumbnails.length) {
    L.push('Thumbnails:');
    for (const t of s.thumbnails) L.push(`  ${t.source}: ${t.format}${t.width ? ` ${t.width}x${t.height}` : ''} at offset ${t.offset}, ${t.length} bytes`);
    L.push('');
  }

  for (const c of s.comments) L.push(`Comment at 0x${hex(c.offset)} (${c.length} bytes): ${JSON.stringify(c.text)}`);
  if (s.comments.length) L.push('');

  if (s.gaps.length) {
    L.push('Gaps / unexpected bytes:');
    for (const g of s.gaps) L.push(`  offset 0x${hex(g.offset)}: ${g.length} bytes (${g.where})`);
    L.push('');
  }

  if (s.eoiOffset >= 0) L.push(`EOI at offset 0x${hex(s.eoiOffset)}`);
  else L.push('No EOI marker.');
  if (s.trailing) L.push(`Data after EOI: ${s.trailing.length} bytes at offset ${s.trailing.offset}`);

  if (s.warnings.length) { L.push(''); L.push('Warnings:'); for (const wn of s.warnings) L.push('  - ' + wn); }
  return L.join('\n');
}

function hex(n) { return n.toString(16).toUpperCase().padStart(6, '0'); }
