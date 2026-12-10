// Image structure tricks: PNG IHDR repair, data around the zlib stream, filter-byte channel,
// RGB under transparent alpha, 16-bit low bytes, APNG frames, GIF frames/delays/extensions/
// palettes, palette-permutation (colour-map order) decoding, palette-index LSB, BMP header gaps,
// row padding, palette reserved bytes, RLE oddities, TIFF unreferenced regions, PVD extraction.

import {
  decodePng, pngChunks, decodeGif, decodeBmp, decodeTiff, toRGBA, gifComposite, pngChunk, PNG_SIG, colorPlanes,
} from './imageDecode.js';
import { decodeBitStream, passwordKey } from './snowCodec.js';
import { crc32, u32be, latin1, concatBytes, pako, scoreBytes, utf8Strict, printableRatio } from './common.js';

// ---------------------------------------------------------------------------
// PNG IHDR repair
// ---------------------------------------------------------------------------

function setU32(b, o, v) { b[o] = v >>> 24; b[o + 1] = (v >>> 16) & 255; b[o + 2] = (v >>> 8) & 255; b[o + 3] = v & 255; }

const CT_CH = { 0: 1, 2: 3, 3: 1, 4: 2, 6: 4 };

/** Bytes per row (without filter byte) for a width. */
export function rowBytesFor(width, depth, ct) { return Math.ceil((width * depth * (CT_CH[ct] || 1)) / 8); }

/**
 * Analyse and repair IHDR width/height. Strategies:
 *  1. CRC check of the stored IHDR.
 *  2. Widths w for which the inflated IDAT length is a multiple of (rowBytes(w)+1) -> h; validated by CRC and by
 *     every row starting with a filter byte 0..4.
 *  3. Full CRC brute force over 1..maxDim (chunked; callback for progress).
 * Returns { declared, crcOk, candidates:[{width,height,crcMatch,filterBytesValid,source}], fixed (Uint8Array|null) }.
 */
export function ihdrRepair(bytes, opts = {}) {
  const b = bytes;
  if (b.length < 33 || !PNG_SIG.every((v, i) => b[i] === v)) throw new Error('not a PNG (bad signature)');
  if (latin1(b, 12, 16) !== 'IHDR') throw new Error('first chunk is not IHDR');
  const len = u32be(b, 8);
  const crcPos = 16 + len;
  const stored = u32be(b, crcPos);
  const region = b.slice(12, crcPos);
  const declared = { width: u32be(b, 16), height: u32be(b, 20) };
  const depth = b[24], ct = b[25], interlace = b[28];
  const crcOk = crc32(region) === stored;
  // inflated IDAT
  const { chunks } = pngChunks(b);
  const z = concatBytes(chunks.filter((c) => c.type === 'IDAT').map((c) => c.data));
  let inflated = new Uint8Array(0);
  try { const inf = new pako.Inflate(); const parts = []; inf.onData = (c) => parts.push(c); inf.push(z, true); inflated = concatBytes(parts); } catch { /* partial */ }
  const crcFor = (w, h) => { setU32(region, 4, w); setU32(region, 8, h); return crc32(region) === stored; };
  const filtersValid = (w, h) => {
    if (interlace) return null;
    const rb = rowBytesFor(w, depth, ct) + 1;
    for (let y = 0; y < h; y++) { const p = y * rb; if (p >= inflated.length) return false; if (inflated[p] > 4) return false; }
    return true;
  };
  const cands = [];
  const seen = new Set();
  const add = (w, h, source) => {
    const k = w + 'x' + h; if (seen.has(k)) return; seen.add(k);
    cands.push({ width: w, height: h, crcMatch: crcFor(w, h), filterBytesValid: filtersValid(w, h), source });
  };
  if (crcOk) add(declared.width, declared.height, 'declared (CRC matches)');
  const maxDim = opts.maxDim || 8192;
  if (!interlace && inflated.length) {
    for (let w = 1; w <= maxDim; w++) {
      const rb = rowBytesFor(w, depth, ct) + 1;
      if (inflated.length % rb === 0) {
        const h = inflated.length / rb;
        if (h >= 1 && h <= 1 << 20 && (crcFor(w, h) || (declared.width === w || declared.height === h || declared.width === 0 || declared.height === 0))) add(w, h, 'inflated length = height x (row bytes + 1)');
      }
    }
    // height-only repair when width is trusted
    if (declared.width > 0) { const rb = rowBytesFor(declared.width, depth, ct) + 1; const h = Math.floor(inflated.length / rb); if (h > 0) add(declared.width, h, 'height from inflated length (width kept)'); }
  }
  if (!cands.some((c) => c.crcMatch) && opts.bruteForce !== false) {
    const maxB = opts.bruteMax || 4096;
    for (let w = 1; w <= maxB; w++) { setU32(region, 4, w); for (let h = 1; h <= maxB; h++) { setU32(region, 8, h); if (crc32(region) === stored) add(w, h, 'CRC brute force'); } }
  }
  const rank = (c) => (c.crcMatch ? 4 : 0) + (c.filterBytesValid ? 2 : 0) + (c.source.startsWith('declared') ? 1 : 0);
  cands.sort((a, c2) => rank(c2) - rank(a));
  let fixed = null;
  const best = cands.find((c) => c.crcMatch || c.filterBytesValid);
  if (best && (best.width !== declared.width || best.height !== declared.height || !crcOk)) {
    fixed = b.slice();
    setU32(fixed, 16, best.width); setU32(fixed, 20, best.height);
    if (!best.crcMatch) setU32(fixed, crcPos, crc32(fixed, 12, crcPos));
  }
  return { declared, depth, colorType: ct, interlace, crcOk, storedCrc: stored, inflatedLength: inflated.length, candidates: cands, best: best || null, fixed };
}

// ---------------------------------------------------------------------------
// PNG data channels
// ---------------------------------------------------------------------------

export function pngDataAnomalies(img) {
  const out = {};
  out.idatTail = img.idatTail;
  out.extraInflated = img.extraInflated;
  out.inflateError = img.inflateError;
  out.expected = img.expectedInflated;
  out.inflated = img.inflated.length;
  out.idatChunks = img.chunks.filter((c) => c.type === 'IDAT').map((c) => ({ offset: c.offset, length: c.length, crcOk: c.crcOk }));
  out.otherChunks = img.chunks.filter((c) => !['IHDR', 'IDAT', 'IEND', 'PLTE'].includes(c.type)).map((c) => ({ type: c.type, offset: c.offset, length: c.length, crcOk: c.crcOk, data: c.data }));
  out.badCrc = img.chunks.filter((c) => !c.crcOk).map((c) => c.type + '@' + c.offset);
  return out;
}

/** Filter-type bytes per row: histogram, invalid values, and data interpretations. */
export function filterByteChannel(img) {
  const f = img.passes ? concatBytes(img.passes.map((p) => p.filters)) : img.filters;
  const hist = new Array(256).fill(0);
  for (const v of f) hist[v]++;
  const invalid = [];
  f.forEach((v, i) => { if (v > 4) invalid.push(i); });
  const interp = [];
  const raw = Uint8Array.from(f);
  interp.push({ name: 'filter bytes as bytes', bytes: raw });
  const lsb = [];
  for (const v of f) lsb.push(v & 1);
  interp.push({ name: 'filter byte LSB, MSB-first', bytes: packBitsArr(lsb, true) });
  interp.push({ name: 'filter type 0 vs non-zero as bits', bytes: packBitsArr(Array.from(f, (v) => (v ? 1 : 0)), true) });
  // base-5 digits: 2 digits per... groups of 4 digits (625) -> byte if <256
  const b5 = [];
  for (let i = 0; i + 4 <= f.length; i += 4) { let v = 0; for (let k = 0; k < 4; k++) v = v * 5 + Math.min(4, f[i + k]); if (v < 256) b5.push(v); else { b5.length = 0; break; } }
  if (b5.length) interp.push({ name: 'base-5 groups of 4 filter types', bytes: Uint8Array.from(b5) });
  for (const it of interp) { const s = scoreBytes(it.bytes); it.score = s.score; it.labels = s.labels; }
  interp.sort((a, b) => b.score - a.score);
  return { count: f.length, histogram: { None: hist[0], Sub: hist[1], Up: hist[2], Average: hist[3], Paeth: hist[4], invalid: f.length - hist.slice(0, 5).reduce((a, c) => a + c, 0) }, invalidRows: invalid, interpretations: interp };
}

function packBitsArr(bits, msb = true) {
  const out = new Uint8Array(Math.floor(bits.length / 8));
  for (let i = 0; i < out.length; i++) { let v = 0; for (let k = 0; k < 8; k++) { const b = bits[i * 8 + k]; v = msb ? (v << 1) | b : v | (b << k); } out[i] = v; }
  return out;
}

/** RGB values of fully transparent pixels (data hidden under alpha 0). */
export function transparentRgb(img) {
  if (!img.hasAlpha) return { transparent: 0, note: 'image has no alpha channel or tRNS' };
  const rgba = toRGBA(img);
  const N = img.width * img.height;
  const bytes = [];
  let count = 0, nonZero = 0;
  const distinct = new Set();
  for (let i = 0; i < N; i++) if (rgba[i * 4 + 3] === 0) {
    count++;
    const r = rgba[i * 4], g = rgba[i * 4 + 1], b = rgba[i * 4 + 2];
    if (r | g | b) nonZero++;
    distinct.add((r << 16) | (g << 8) | b);
    bytes.push(r, g, b);
  }
  const opaque = rgba.slice();
  for (let i = 0; i < N; i++) opaque[i * 4 + 3] = 255;
  const rgb = Uint8Array.from(bytes);
  const lsbBits = Array.from(rgb, (v) => v & 1);
  // structure: dominant colour among transparent pixels, how many differ from it, their contrast and connected shapes
  const W = img.width, H = img.height;
  const counts = new Map();
  for (let i = 0; i < N; i++) if (rgba[i * 4 + 3] === 0) { const k = (rgba[i * 4] << 16) | (rgba[i * 4 + 1] << 8) | rgba[i * 4 + 2]; counts.set(k, (counts.get(k) || 0) + 1); }
  let dom = 0, domN = -1; for (const [k, n] of counts) if (n > domN) { dom = k; domN = n; }
  const dr = dom >> 16, dg = (dom >> 8) & 255, db = dom & 255;
  const off = new Uint8Array(N);
  let differing = 0, maxContrast = 0;
  for (let i = 0; i < N; i++) if (rgba[i * 4 + 3] === 0) {
    const c = Math.max(Math.abs(rgba[i * 4] - dr), Math.abs(rgba[i * 4 + 1] - dg), Math.abs(rgba[i * 4 + 2] - db));
    if (c > 0) { differing++; if (c > maxContrast) maxContrast = c; if (c >= 16) off[i] = 1; }
  }
  // connected components (4-neighbour) of contrasting transparent pixels
  const seen = new Uint8Array(N);
  let components = 0, largest = 0;
  for (let i = 0; i < N; i++) if (off[i] && !seen[i]) {
    components++; let size = 0; const st = [i]; seen[i] = 1;
    while (st.length) { const p = st.pop(); size++; const x = p % W, y = (p / W) | 0; for (const q of [x > 0 ? p - 1 : -1, x < W - 1 ? p + 1 : -1, y > 0 ? p - W : -1, y < H - 1 ? p + W : -1]) if (q >= 0 && off[q] && !seen[q]) { seen[q] = 1; st.push(q); } }
    if (size > largest) largest = size;
  }
  const shapes = components > 0 && largest >= 3;
  const suspicious = differing > 0 && (shapes || maxContrast >= 16 || distinct.size > 2);
  return { transparent: count, withNonZeroRgb: nonZero, distinctColours: distinct.size, differingFromDominant: differing, maxContrast, components, largestComponent: largest, shapes, rgbStream: rgb, lsbStream: packBitsArr(lsbBits, true), opaqueRgba: opaque, width: W, height: H, suspicious };
}

/** Low bytes of 16-bit samples: as a stream, as an 8-bit image, and their LSB plane. */
export function lowBytes16(img) {
  if (img.bitDepth !== 16) return { error: `image is ${img.bitDepth}-bit (16-bit samples needed)` };
  const s = img.samples;
  const low = new Uint8Array(s.length);
  for (let i = 0; i < s.length; i++) low[i] = s[i] & 0xff;
  const N = img.width * img.height, n = img.nChannels;
  const rgba = new Uint8Array(N * 4);
  for (let i = 0; i < N; i++) {
    if (n <= 2) { rgba[i * 4] = rgba[i * 4 + 1] = rgba[i * 4 + 2] = low[i * n]; rgba[i * 4 + 3] = 255; }
    else { rgba[i * 4] = low[i * n]; rgba[i * 4 + 1] = low[i * n + 1]; rgba[i * 4 + 2] = low[i * n + 2]; rgba[i * 4 + 3] = 255; }
  }
  // how random are the low bytes vs high bytes (PNG from 8-bit source has low = high)
  let equal = 0; for (let i = 0; i < s.length; i++) if ((s[i] >> 8) === (s[i] & 0xff)) equal++;
  return { lowStream: low, lowRgba: rgba, width: img.width, height: img.height, lowEqualsHigh: equal / s.length, lsbStream: packBitsArr(Array.from(low, (v) => v & 1), true) };
}

// ---------------------------------------------------------------------------
// APNG
// ---------------------------------------------------------------------------

export function apngFrames(bytes) {
  const { chunks } = pngChunks(bytes);
  const ihdr = chunks.find((c) => c.type === 'IHDR');
  if (!ihdr) throw new Error('no IHDR');
  const actl = chunks.find((c) => c.type === 'acTL');
  const frames = [];
  let cur = null;
  let defaultInAnim = false;
  let idatSeen = false;
  for (const c of chunks) {
    if (c.type === 'fcTL') {
      const d = c.data;
      cur = { seq: u32be(d, 0), width: u32be(d, 4), height: u32be(d, 8), x: u32be(d, 12), y: u32be(d, 16), delayNum: (d[20] << 8) | d[21], delayDen: (d[22] << 8) | d[23], dispose: d[24], blend: d[25], parts: [], fromIdat: false, offset: c.offset };
      frames.push(cur);
      if (!idatSeen) defaultInAnim = true;
    } else if (c.type === 'IDAT') {
      idatSeen = true;
      if (cur && frames.length === 1 && defaultInAnim) { cur.parts.push(c.data); cur.fromIdat = true; }
    } else if (c.type === 'fdAT' && cur) cur.parts.push(c.data.subarray(4));
  }
  const plte = chunks.find((c) => c.type === 'PLTE');
  const trns = chunks.find((c) => c.type === 'tRNS');
  const out = [];
  for (const f of frames) {
    const ih = ihdr.data.slice();
    setU32(ih, 0, f.width); setU32(ih, 4, f.height);
    const synth = concatBytes([new Uint8Array(PNG_SIG), pngChunk('IHDR', ih), ...(plte ? [pngChunk('PLTE', plte.data)] : []), ...(trns ? [pngChunk('tRNS', trns.data)] : []), pngChunk('IDAT', concatBytes(f.parts)), pngChunk('IEND', new Uint8Array(0))]);
    let rgba = null, err = null;
    try { const fi = decodePng(synth); rgba = toRGBA(fi); } catch (e) { err = e.message; }
    out.push({ ...f, parts: undefined, dataBytes: f.parts.reduce((a, p) => a + p.length, 0), delay: f.delayDen ? f.delayNum / f.delayDen : f.delayNum / 100, rgba, error: err });
  }
  const notes = [];
  if (actl) { const n = u32be(actl.data, 0); if (n !== frames.length) notes.push(`acTL declares ${n} frames but ${frames.length} fcTL chunks are present (frames beyond the declared count are not played)`); }
  if (frames.length && !defaultInAnim) notes.push('the default image (IDAT) is not part of the animation: animation-aware viewers never show it, others show only it');
  const W = u32be(ihdr.data, 0), H = u32be(ihdr.data, 4);
  for (const f of frames) if (f.x + f.width > W || f.y + f.height > H) notes.push(`frame seq ${f.seq} extends outside the canvas`);
  const seqs = chunks.filter((c) => c.type === 'fcTL' || c.type === 'fdAT').map((c) => u32be(c.data, 0));
  for (let i = 0; i < seqs.length; i++) if (seqs[i] !== i) { notes.push(`sequence numbers are not 0..n-1 in order (found ${seqs[i]} at position ${i})`); break; }
  return { declaredFrames: actl ? u32be(actl.data, 0) : null, plays: actl ? u32be(actl.data, 4) : null, defaultImageInAnimation: defaultInAnim, frames: out, notes, delayBytes: Uint8Array.from(frames.map((f) => f.delayNum & 255)) };
}

// ---------------------------------------------------------------------------
// GIF
// ---------------------------------------------------------------------------

export function gifReport(gif) {
  const frames = gif.frames.map((f) => ({
    index: f.index, offset: f.offset, left: f.left, top: f.top, width: f.width, height: f.height, interlaced: f.interlaced,
    localPalette: f.localPalette ? f.localPalette.length / 4 : 0, delay: f.gce ? f.gce.delay : null, disposal: f.gce ? f.gce.disposal : null,
    transparentIndex: f.gce && f.gce.transparentFlag ? f.gce.transparentIndex : null, userInput: f.gce ? f.gce.userInput : null, reservedBits: f.gce ? f.gce.reservedBits : null,
    lzwMinCode: f.lzwMinCode, lzwBytes: f.lzwBytes, pixelsDecoded: f.produced, endCodeSeen: f.sawEoi, outside: f.left + f.width > gif.width || f.top + f.height > gif.height,
  }));
  const delays = frames.map((f) => f.delay ?? 0);
  const channels = [];
  if (frames.length > 1) {
    channels.push({ name: 'delays (low byte) as bytes', bytes: Uint8Array.from(delays.map((d) => d & 255)) });
    channels.push({ name: 'delay LSB bits', bytes: packBitsArr(delays.map((d) => d & 1)) });
    channels.push({ name: 'disposal method as bits (non-zero = 1)', bytes: packBitsArr(frames.map((f) => (f.disposal ? 1 : 0))) });
    const dset = [...new Set(delays)].sort((a, b) => a - b);
    if (dset.length === 2) channels.push({ name: `two delay values ${dset[0]}=0 / ${dset[1]}=1`, bytes: packBitsArr(delays.map((d) => (d === dset[1] ? 1 : 0))) });
    channels.push({ name: 'frame left offsets as bytes', bytes: Uint8Array.from(frames.map((f) => f.left & 255)) });
  }
  for (let i = channels.length - 1; i >= 0; i--) if (!channels[i].bytes.length) channels.splice(i, 1);
  for (const c of channels) { const s = scoreBytes(c.bytes); c.score = s.score; c.labels = s.labels; c.text = utf8Strict(c.bytes); }
  channels.sort((a, b) => b.score - a.score);
  const ext = gif.extensions.filter((e) => e.kind !== 'graphic-control').map((e) => ({ kind: e.kind, offset: e.offset, identifier: e.identifier, length: e.data ? e.data.length : 0, data: e.data, text: e.data ? latin1(e.data) : '' }));
  const notes = [];
  if (gif.trailing.length) notes.push(`${gif.trailing.length} bytes after the trailer`);
  for (const f of frames) { if (f.outside) notes.push(`frame ${f.index} extends outside the logical screen`); if (f.pixelsDecoded < f.width * f.height) notes.push(`frame ${f.index} LZW data ends early`); if (f.reservedBits) notes.push(`frame ${f.index} graphic control reserved bits = ${f.reservedBits}`); }
  // Only whole bytes after the byte holding the end code are data (the rest of that byte is padding).
  for (const f of gif.frames) { const extra = Math.floor((f.unusedLzwBits || 0) / 8); if (f.sawEoi && extra >= 1) notes.push(`frame ${f.index}: ${extra} byte${extra === 1 ? '' : 's'} of LZW data after the end code`); }
  return { width: gif.width, height: gif.height, version: gif.version, globalPalette: gif.globalPalette ? gif.globalPalette.length / 4 : 0, frames, extensions: ext, channels, notes };
}

/** Palette analysis: usage counts, unused entries (and their bytes), duplicates, sort order, local vs global. */
export function paletteAnalysis(img) {
  if (img.colorType !== 'palette' || !img.palette) return { error: 'image is not palette-based' };
  const pal = img.palette;
  const n = pal.length / 4;
  const used = new Array(n).fill(0);
  const N = img.width * img.height;
  const indices = [];
  if (img.format === 'gif') for (const f of img.frames) indices.push(f.indices); else indices.push(img.samples.subarray(0, N));
  let outOfRange = 0;
  for (const arr of indices) for (const v of arr) { if (v < n) used[v]++; else outOfRange++; }
  const entries = [];
  for (let i = 0; i < n; i++) entries.push({ index: i, r: pal[i * 4], g: pal[i * 4 + 1], b: pal[i * 4 + 2], a: pal[i * 4 + 3], used: used[i] });
  const unused = entries.filter((e) => !e.used);
  const unusedBytes = Uint8Array.from(unused.flatMap((e) => [e.r, e.g, e.b]));
  const byColour = new Map();
  for (const e of entries) { const k = (e.r << 16) | (e.g << 8) | e.b; if (!byColour.has(k)) byColour.set(k, []); byColour.get(k).push(e.index); }
  const duplicates = [...byColour.values()].filter((l) => l.length > 1);
  // duplicate-index channel: pixels using duplicated colours -> 0 for first index, 1 for others
  let dupBits = [];
  if (duplicates.length) {
    const first = new Map(); for (const l of duplicates) for (const i of l) first.set(i, l[0]);
    for (const arr of indices) for (const v of arr) if (first.has(v)) dupBits.push(v === first.get(v) ? 0 : 1);
  }
  const rgbVal = entries.map((e) => (e.r << 16) | (e.g << 8) | e.b);
  let ascending = 0; for (let i = 1; i < n; i++) if (rgbVal[i] >= rgbVal[i - 1]) ascending++;
  const lum = entries.map((e) => 0.299 * e.r + 0.587 * e.g + 0.114 * e.b);
  let lumAsc = 0; for (let i = 1; i < n; i++) if (lum[i] >= lum[i - 1]) lumAsc++;
  const res = {
    entries: n, usedEntries: n - unused.length, outOfRange, unused: unused.map((e) => e.index), unusedBytes, unusedText: printableRatio(unusedBytes) > 0.9 ? latin1(unusedBytes) : null,
    duplicates, duplicateIndexBits: dupBits.length, duplicateIndexStream: packBitsArr(dupBits), rgbSortedFraction: n > 1 ? ascending / (n - 1) : 1, luminanceSortedFraction: n > 1 ? lumAsc / (n - 1) : 1, list: entries,
  };
  if (img.format === 'gif') {
    res.localPalettes = img.frames.filter((f) => f.localPalette).map((f) => {
      const lp = f.localPalette, g = img.globalPalette;
      const set = (p) => new Set(Array.from({ length: p.length / 4 }, (_, i) => (p[i * 4] << 16) | (p[i * 4 + 1] << 8) | p[i * 4 + 2]));
      const same = g ? [...set(lp)].every((c) => set(g).has(c)) && set(lp).size === set(g).size : false;
      const identical = g && g.length === lp.length && g.every((v, i) => v === lp[i]);
      return { frame: f.index, entries: lp.length / 4, identicalToGlobal: !!identical, sameColoursReordered: same && !identical };
    });
  }
  return res;
}

/** Render an indexed image with a modified palette: 'random' (seeded), 'isolate' (one index white, rest black), or explicit. */
export function paletteRemap(img, mode = 'random', arg = 1) {
  if (img.colorType !== 'palette') throw new Error('image is not palette-based');
  const n = img.palette.length / 4;
  const pal = new Uint8Array(n * 4);
  let seed = (arg === '' || arg == null || Number.isNaN(+arg) ? 1 : +arg) >>> 0;
  const rnd = () => { seed = (seed * 1103515245 + 12345) >>> 0; return (seed >>> 16) & 255; };
  for (let i = 0; i < n; i++) {
    if (mode === 'isolate') { const on = i === +arg; pal[i * 4] = pal[i * 4 + 1] = pal[i * 4 + 2] = on ? 255 : 0; }
    else if (mode === 'parity') { const on = i & 1; pal[i * 4] = pal[i * 4 + 1] = pal[i * 4 + 2] = on ? 255 : 0; }
    else { pal[i * 4] = rnd(); pal[i * 4 + 1] = rnd(); pal[i * 4 + 2] = rnd(); }
    pal[i * 4 + 3] = 255;
  }
  const N = img.width * img.height;
  const out = new Uint8Array(N * 4);
  for (let i = 0; i < N; i++) { const v = img.samples[i]; out.set(v < n ? pal.subarray(v * 4, v * 4 + 4) : [255, 0, 255, 255], i * 4); }
  return out;
}

/**
 * Palette-index LSB (EzStego-style): index -> position in a sorted palette -> LSB.
 * order: 'index' (raw index), 'luminance' (sort by 0.299R+0.587G+0.114B), 'rgb' (by 24-bit value).
 */
export function paletteIndexLsb(img, order = 'luminance', scan = 'xy') {
  if (img.colorType !== 'palette') throw new Error('image is not palette-based');
  const n = img.palette.length / 4;
  const p = img.palette;
  const idx = Array.from({ length: n }, (_, i) => i);
  if (order === 'luminance') idx.sort((a, b) => (0.299 * p[a * 4] + 0.587 * p[a * 4 + 1] + 0.114 * p[a * 4 + 2]) - (0.299 * p[b * 4] + 0.587 * p[b * 4 + 1] + 0.114 * p[b * 4 + 2]) || a - b);
  else if (order === 'rgb') idx.sort((a, b) => ((p[a * 4] << 16) | (p[a * 4 + 1] << 8) | p[a * 4 + 2]) - ((p[b * 4] << 16) | (p[b * 4 + 1] << 8) | p[b * 4 + 2]) || a - b);
  const pos = new Uint16Array(256);
  idx.forEach((orig, i) => { pos[orig] = i; });
  const W = img.width, H = img.height;
  const bits = [];
  if (scan === 'yx') { for (let x = 0; x < W; x++) for (let y = 0; y < H; y++) bits.push(pos[img.samples[y * W + x]] & 1); }
  else for (let i = 0; i < W * H; i++) bits.push(pos[img.samples[i]] & 1);
  return { msbFirst: packBitsArr(bits, true), lsbFirst: packBitsArr(bits, false) };
}

// ---------------------------------------------------------------------------
// Colour-map permutation (global colour table order) decoding
// ---------------------------------------------------------------------------

/** Decode the integer encoded by the order of unique colours in the global colour table, then optional ICE / Huffman. */
export function gifPermutationDecode(gif, { password = null, compressed = false, v1 = false } = {}) {
  const g = gif.globalPalette;
  if (!g) return { error: 'GIF has no global colour table' };
  const n = g.length / 4;
  const uniq = [];
  const seen = new Set();
  for (let i = 0; i < n; i++) { const k = (g[i * 4] << 16) | (g[i * 4 + 1] << 8) | g[i * 4 + 2]; if (!seen.has(k)) { seen.add(k); uniq.push({ rgb: k, r: g[i * 4], g: g[i * 4 + 1], b: g[i * 4 + 2] }); } }
  const nc = uniq.length;
  const ci = uniq.map((u, i) => ({ ...u, pos: i }));
  if (password && !v1) {
    const { key } = passwordKey(password);
    for (const c of ci) c.ct = key.encrypt(Uint8Array.from([c.r, c.g, c.b, 0, 0, 0, 0, 0]));
    ci.sort((a, b) => { for (let i = 0; i < 8; i++) if (a.ct[i] !== b.ct[i]) return a.ct[i] - b.ct[i]; return 0; });
  } else ci.sort((a, b) => a.rgb - b.rgb);
  let v = 0n;
  for (let i = 0; i < nc - 1; i++) {
    const pos = ci[i].pos;
    v = v * BigInt(nc - i) + BigInt(pos);
    for (let j = i + 1; j < nc; j++) if (ci[j].pos > pos) ci[j].pos--;
  }
  // bits LSB-first, drop the top sentinel bit
  const bits = [];
  let t = v;
  while (t > 0n) { bits.push(Number(t & 1n)); t >>= 1n; }
  if (bits.length) bits.pop();
  const r = decodeBitStream(bits, { password: password || null, compressed });
  return { uniqueColours: nc, capacityBits: Math.max(0, Math.floor(log2Factorial(nc))), messageBits: bits.length, value: v, bytes: r.bytes, text: utf8Strict(r.bytes), residualBits: r.residualBits, error: r.error };
}

function log2Factorial(n) { let s = 0; for (let i = 2; i <= n; i++) s += Math.log2(i); return s; }

// ---------------------------------------------------------------------------
// BMP structure
// ---------------------------------------------------------------------------

export function bmpStructure(bmp, bytes) {
  const notes = [];
  const res = { width: bmp.width, height: bmp.height, bitCount: bmp.bmpBitCount, compression: bmp.compression, dibSize: bmp.dibSize, topDown: bmp.topDown, pixelOffset: bmp.pixOff };
  res.reserved = { bfReserved1: bytes[6] | (bytes[7] << 8), bfReserved2: bytes[8] | (bytes[9] << 8) };
  if (res.reserved.bfReserved1 || res.reserved.bfReserved2) notes.push(`file header reserved fields are non-zero (${res.reserved.bfReserved1}, ${res.reserved.bfReserved2})`);
  if (bmp.fileSizeField !== bytes.length) notes.push(`bfSize field ${bmp.fileSizeField} differs from the actual file size ${bytes.length}`);
  res.gap = bmp.gap ? { offset: bmp.gap.offset, length: bmp.gap.length, data: bmp.gap.data } : null;
  if (bmp.gap && bmp.gap.data.some((x) => x)) notes.push(`${bmp.gap.length} bytes between the header/palette and the pixel array contain data`);
  res.trailing = bmp.trailing;
  if (bmp.trailing.length) notes.push(`${bmp.trailing.length} bytes after the pixel array`);
  // palette reserved bytes (4th byte of each RGBQUAD)
  if (bmp.palette && bmp.dibSize !== 12) {
    const resv = [];
    for (let i = 0; i < bmp.paletteCount; i++) resv.push(bytes[bmp.palStart + i * 4 + 3]);
    res.paletteReserved = Uint8Array.from(resv);
    if (resv.some((x) => x)) notes.push(`palette reserved bytes are non-zero (${resv.filter((x) => x).length} of ${resv.length})`);
  }
  // row padding channel
  if (bmp.compression === 0 || bmp.compression === 3) {
    const pad = bmp.rowSize - bmp.usedRowBytes;
    res.paddingBytesPerRow = pad;
    if (pad > 0) {
      const fileOrder = [];
      for (let fy = 0; fy < bmp.height; fy++) { const y = bmp.topDown ? fy : bmp.height - 1 - fy; fileOrder.push(bmp.rows[y].subarray(bmp.usedRowBytes)); }
      res.paddingStream = concatBytes(fileOrder);
      if (res.paddingStream.some((x) => x)) notes.push(`row padding bytes contain data (${res.paddingStream.filter((x) => x).length} non-zero)`);
    }
    // unused bits inside the last used byte (1/4 bpp)
    const usedBits = bmp.width * bmp.bmpBitCount;
    if (usedBits % 8) {
      const extra = 8 - (usedBits % 8);
      const bits = [];
      for (let fy = 0; fy < bmp.height; fy++) { const y = bmp.topDown ? fy : bmp.height - 1 - fy; const v = bmp.rows[y][bmp.usedRowBytes - 1]; for (let k = extra - 1; k >= 0; k--) bits.push((v >> k) & 1); }
      res.unusedBitsStream = packBitsArr(bits);
      if (bits.some((x) => x)) notes.push(`unused low bits of the last pixel byte in each row carry data (${extra} bits per row)`);
    }
  }
  if (bmp.bmpBitCount === 32 && bmp.compression === 0) {
    const N = bmp.width * bmp.height;
    const x = new Uint8Array(N);
    for (let i = 0; i < N; i++) x[i] = bmp.samples[i * 4 + 3];
    res.fourthByteStream = x;
    const distinct = new Set(x);
    if (distinct.size > 1) notes.push(`32-bit BI_RGB fourth byte (normally unused) takes ${distinct.size} different values`);
  }
  if (bmp.rleInfo) { res.rle = bmp.rleInfo; for (const o of bmp.rleInfo.oddities) notes.push('RLE: ' + o); }
  res.notes = notes.concat(bmp.warnings);
  return res;
}

// ---------------------------------------------------------------------------
// PVD (Wu-Tsai) extraction
// ---------------------------------------------------------------------------

export const PVD_PRESETS = {
  'wu-tsai-6': [8, 8, 16, 32, 64, 128],
  'wu-tsai-13': [2, 2, 4, 4, 4, 8, 8, 16, 16, 32, 32, 64, 64],
  'pow2-8': [8, 8, 16, 32, 64, 128],
  'narrow-3bit': [8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8],
};

function rangesFromWidths(widths) {
  const r = []; let lo = 0;
  for (const w of widths) { r.push([lo, lo + w - 1, Math.log2(w)]); lo += w; }
  return r;
}

/**
 * Extract PVD bits. opts: { table (preset name or comma widths), channel 'gray'|'r'|'g'|'b'|'rgb', traversal 'raster'|'zigzag'|'column' }.
 * Non-overlapping pairs of horizontally adjacent pixels; bits of (|d| - lower) MSB-first.
 */
export function pvdExtract(img, opts = {}) {
  const widths = typeof opts.table === 'string' && PVD_PRESETS[opts.table] ? PVD_PRESETS[opts.table] : String(opts.table || 'wu-tsai-6').split(/[\s,]+/).map(Number);
  if (widths.reduce((a, c) => a + c, 0) !== 256 || widths.some((w) => !Number.isInteger(Math.log2(w)))) throw new Error('range table widths must be powers of two summing to 256');
  const ranges = rangesFromWidths(widths);
  const lookup = new Array(256);
  for (const [lo, hi, t] of ranges) for (let d = lo; d <= hi; d++) lookup[d] = [lo, t];
  const rgba = toRGBA(img);
  const W = img.width, H = img.height;
  const chans = opts.channel === 'rgb' ? [0, 1, 2] : opts.channel === 'r' ? [0] : opts.channel === 'g' ? [1] : opts.channel === 'b' ? [2] : ['gray'];
  const val = (i, c) => (c === 'gray' ? Math.round(0.299 * rgba[i * 4] + 0.587 * rgba[i * 4 + 1] + 0.114 * rgba[i * 4 + 2]) : rgba[i * 4 + c]);
  const seq = [];
  const tr = opts.traversal || 'raster';
  if (tr === 'column') { for (let x = 0; x < W; x++) for (let y = 0; y < H; y++) seq.push(y * W + x); }
  else for (let y = 0; y < H; y++) { const rev = tr === 'zigzag' && y & 1; for (let x = 0; x < W; x++) seq.push(y * W + (rev ? W - 1 - x : x)); }
  const bits = [];
  for (const c of chans) for (let k = 0; k + 1 < seq.length; k += 2) {
    const d = Math.abs(val(seq[k + 1], c) - val(seq[k], c));
    const [lo, t] = lookup[d];
    const v = d - lo;
    for (let i = t - 1; i >= 0; i--) bits.push((v >> i) & 1);
  }
  return { bits: bits.length, msbFirst: packBitsArr(bits, true), lsbFirst: packBitsArr(bits, false), ranges };
}

/** Reference PVD embedder (Wu-Tsai 2003 formulas) for gray/single channel, used by tests. */
export function pvdEmbed(values, payloadBits, widths) {
  const ranges = rangesFromWidths(widths);
  const out = Uint8Array.from(values);
  let bi = 0;
  for (let k = 0; k + 1 < out.length && bi < payloadBits.length; k += 2) {
    const p1 = out[k], p2 = out[k + 1];
    const d = p2 - p1, ad = Math.abs(d);
    const [lo, hi, t] = ranges.find(([l, h]) => ad >= l && ad <= h);
    let b = 0; for (let i = 0; i < t; i++) b = (b << 1) | (bi < payloadBits.length ? payloadBits[bi++] : 0);
    const nd = d >= 0 ? lo + b : -(lo + b);
    const m = nd - d;
    // Wu-Tsai: split the change between both pixels
    let q1, q2;
    if (d % 2 !== 0) { q1 = p1 - Math.ceil(m / 2); q2 = p2 + Math.floor(m / 2); } else { q1 = p1 - Math.floor(m / 2); q2 = p2 + Math.ceil(m / 2); }
    if (q1 < 0 || q1 > 255 || q2 < 0 || q2 > 255) { bi -= t; continue; } // falling-off-boundary pair: skipped by the test embedder
    out[k] = q1; out[k + 1] = q2;
    void hi;
  }
  return { out, embedded: bi };
}

// ---------------------------------------------------------------------------
// TIFF
// ---------------------------------------------------------------------------

export function tiffUnreferenced(bytes) {
  const t = decodeTiff(bytes);
  const gaps = t.gaps.filter((g) => !g.alignmentPad);
  return { littleEndian: t.littleEndian, ifds: t.ifds.length, regions: t.regions.length, gaps, warnings: t.warnings, width: t.width, height: t.height, compression: t.compression };
}

export { decodeGif, decodeBmp, gifComposite, colorPlanes };
