// Catalogue operations for the pixel-domain and text steganography pack.
// Every op takes the catalogue's single string input plus positional parameters and returns a string.

import { loadImage, toRGBA, pngDataUrl, decodeGif, decodeBmp, decodePng } from './imageDecode.js';
import { extractBits, parseSpec, parseBitsSpec, sweep, specTitle } from './bitExtract.js';
import * as T from './toolExtractors.js';
import * as S from './structure.js';
import * as P from './piet.js';
import * as Dt from './detectors.js';
import * as X from './textStego.js';
import { pako, plausiblePlaintext, inputBytes, bytesOut, OUTPUT_OPTIONS, preview, hexdump, title, bool, int, num, errMsg, parseWordlist, latin1, utf8Strict } from './common.js';

const E = (e) => 'Error: ' + errMsg(e);
function textChunk(c) {
  const d = c.data;
  const nul = d.indexOf(0);
  if (nul < 1) return null;
  const key = latin1(d.subarray(0, nul));
  try {
    if (c.type === 'tEXt') return `${key} = ${JSON.stringify(latin1(d.subarray(nul + 1)))}`;
    if (c.type === 'zTXt') return `${key} = ${JSON.stringify(latin1(pako.inflate(d.subarray(nul + 2))))} (inflated)`;
    if (c.type === 'iTXt') {
      const comp = d[nul + 1]; let p = nul + 3; const l1 = d.indexOf(0, p); p = l1 + 1; const l2 = d.indexOf(0, p); p = l2 + 1;
      const body = d.subarray(p);
      return `${key} = ${JSON.stringify(new TextDecoder().decode(comp ? pako.inflate(body) : body))}${comp ? ' (inflated)' : ''}`;
    }
  } catch (e) { return `${key}: compressed text does not inflate (${errMsg(e)})`; }
  return null;
}
const OUT = (d, fmt, what) => (d && d.length ? bytesOut(d, fmt) : `Error: no data extracted (${what})`);
const yes = (b) => (b ? 'yes' : 'no');
const img8 = (w, h, rgba) => pngDataUrl(w, h, rgba);

function loadImg(input) {
  try { return loadImage(input); } catch (e) { throw new Error(errMsg(e)); }
}

// ---------------------------------------------------------------------------
// Bit-field extraction and sweep
// ---------------------------------------------------------------------------

export function opBitfieldExtract(input, spec, bits, step, offset, shift, invert, limit, padding, sampleMode, stripZeros, outFmt) {
  try {
    const img = loadImg(input);
    const o = parseSpec(spec || 'b1,rgb,lsb,xy');
    if (bits) { const b = parseBitsSpec(bits); if (b.length !== 1) return 'Error: the bits override takes one value (a count, a mask or list:...)'; o.bits = b[0]; }
    if (!o.order) o.order = img.format === 'bmp' ? 'xY' : 'xy';
    const data = extractBits(img, { ...o, step: int(step, 1), offset: int(offset, 0), shift: int(shift, 0), invert: bool(invert), limit: int(limit, 0), padding: bool(padding, true), sampleMode: sampleMode || o.sampleMode || 'color', stripTailZeros: bool(stripZeros, true) });
    return OUT(data, outFmt || 'auto', 'the selected channels and bits yield no bytes for this image, or only zero bytes that were stripped');
  } catch (e) { return E(e); }
}

export function opLsbSweep(input, orders, channelSet, bits, prime, limit, minScore, paletteIndex) {
  try {
    const img = loadImg(input);
    const r = sweep(img, { orders: orders || 'all', channels: channelSet || 'default', bits: bits || '1-8', prime: prime === 'yes' ? true : prime === 'no' ? false : 'both', limit: int(limit, 256), minScore: int(minScore, 30), paletteIndex: bool(paletteIndex, true) });
    const lines = [title('LSB Bit-Field Sweep'), `Image: ${img.format.toUpperCase()} ${img.width}x${img.height}, ${img.colorType}, ${img.bitDepth}-bit`, `Configurations tried: ${r.total}; bytes examined per configuration: ${r.limit}; identical outputs merged: ${r.duplicates}`, `Hits (score >= ${int(minScore, 30)}): ${r.results.length}`, ''];
    for (const h of r.results) {
      lines.push(`[${String(h.score).padStart(3)}] ${h.title}  entropy ${h.entropy.toFixed(2)}  ${h.labels.join('; ')}`);
      lines.push('      ' + preview(h.data, 120));
      if (h.sameAs.length) lines.push('      same output: ' + h.sameAs.join(' '));
    }
    if (!r.results.length) lines.push('No configuration produced data above the score threshold.');
    lines.push('', 'Extract any hit in full with the Bit-Field Extract operation and its spec string.');
    return lines.join('\n');
  } catch (e) { return E(e); }
}

// ---------------------------------------------------------------------------
// Tool formats
// ---------------------------------------------------------------------------

export function opToolDetect(input, password) {
  try {
    const bytes = inputBytes(input);
    let img = null;
    try { img = loadImg(input); } catch (e) { if (!(bytes[0] === 0xff && bytes[1] === 0xd8)) return E(e); }
    const found = img ? T.detectTools(img, bytes, { password: password || '', allGenerators: true }) : [];
    if (!img) { const e = T.steganoExifDecode(bytes); if (!e.error) found.push({ tool: 'EXIF ImageDescription zlib(base64) payload', confidence: 'certain', ...e }); }
    const lines = [title('Embedding Format Detector'), img ? `Image: ${img.format.toUpperCase()} ${img.width}x${img.height} ${img.colorType}` : 'JPEG input: EXIF check only', ''];
    if (!found.length) lines.push('No known embedding-tool header or layout recognised.');
    for (const f of found) {
      lines.push(`* ${f.tool} [${f.confidence}]`);
      for (const k of ['length', 'bits', 'filename', 'note', 'variant']) if (f[k] !== undefined && f[k] !== '') lines.push(`    ${k}: ${f[k]}`);
      if (f.header) lines.push(`    header: data ${f.header.dataLength} bytes, ${f.header.channelBits} bit(s) per channel, compressed ${yes(f.header.compressed)}, encrypted ${yes(f.header.encrypted)}${f.header.encrypted ? ' (' + (f.header.algorithm || 'AES128') + ')' : ''}, file name "${f.header.fileName}"`);
      if (f.magic) lines.push(`    signature ${f.magic}, bitloss ${f.bitloss}, size ${f.secretSize}, type ${f.mimeType}`);
      if (f.text != null) lines.push('    text: ' + JSON.stringify(f.text));
      else if (f.data) lines.push('    data: ' + preview(f.data, 96));
    }
    return lines.join('\n');
  } catch (e) { return E(e); }
}

export async function opToolExtract(input, tool, password, generator, generatorArg, shift, numLsb, outFmt) {
  try {
    const bytes = inputBytes(input);
    const t = tool || 'openstego-lsb';
    const fmt = outFmt || 'auto';
    if (t === 'stegano-exif') { const r = T.steganoExifDecode(bytes); return r.error ? 'Error: ' + r.error : bytesOut(r.data, fmt); }
    const img = loadImg(input);
    switch (t) {
      case 'openstego-lsb': case 'openstego-random': {
        const h = T.openstegoExtract(img, t === 'openstego-random' ? 'randlsb' : 'lsb', t === 'openstego-random' ? password || '' : '');
        if (h.error) return 'Error: ' + h.error + (t === 'openstego-random' ? ' (the random order is seeded by the password: try the right one)' : '');
        const d = T.openstegoFinish(h, password || '');
        if (!d) return `Error: header found (${h.dataLength} bytes, encrypted ${yes(h.encrypted)} ${h.algorithm || ''}, compressed ${yes(h.compressed)}) but decryption or decompression failed: wrong or missing password`;
        if (h.encrypted && !h.compressed) { const pl = plausiblePlaintext(d); if (!pl.ok) return `Error: padding is valid but the plaintext is implausible (${pl.why}); likely a wrong password. Decrypted bytes: ${bytesOut(d, 'hex')}`; }
        return bytesOut(d, fmt);
      }
      case 'stegpy': {
        const r = T.stegpyRaw(img);
        if (r.error) return 'Error: ' + r.error;
        let msg = r.msg;
        if (password) { msg = await T.stegpyDecrypt(r.msg, password); if (!msg) return 'Error: decryption failed (wrong password or not an encrypted payload)'; }
        const p = T.stegpyParse(msg);
        if (!p) return T.stegpyLooksEncrypted(r.msg) ? 'Error: payload is encrypted (salt + token found): supply the password' : 'Error: no "stegv3" header found';
        if (p.error) return 'Error: ' + p.error;
        return bytesOut(p.data, fmt);
      }
      case 'stegano-lsb': {
        const enc = numLsb === 'utf32' ? 'bytes' : 'bytes';
        const r = T.steganoLsbDecode(img, generator || 'identity', generatorArg === '' ? null : generatorArg, int(shift, 0), enc);
        if (r.error) return 'Error: ' + r.error;
        if (r.text == null) { const u32 = T.steganoDecodeUtf32(r.data); if (u32 != null) return u32; }
        return bytesOut(r.data, fmt);
      }
      case 'stegano-red': { const r = T.steganoRedDecode(img); return r.error ? 'Error: ' + r.error : bytesOut(r.data, fmt); }
      case 'cloacked': {
        const c = T.cloackedExtract(img);
        if (c.error) return 'Error: ' + c.error;
        if (!password) return 'Error: the blob is AES-256-CBC encrypted; supply the password (raw blob: ' + bytesOut(c.data, 'hex') + ')';
        const d = T.cloackedDecrypt(c.data, password);
        if (!d) return 'Error: wrong password (padding check failed)';
        const pl = plausiblePlaintext(d);
        return pl.ok ? bytesOut(d, fmt) : `Error: padding is valid but the plaintext is implausible (${pl.why}); this happens for about 1 in 256 wrong passwords. Decrypted bytes: ${bytesOut(d, 'hex')}`;
      }
      case 'lsbsteg': {
        const rs = T.lsbStegDecode(img, 'auto');
        if (!rs.length) return 'Error: no plausible length header in the sequential B,G,R plane fill';
        return rs.map((r) => `${r.variant}, ${r.length} bytes:\n${bytesOut(r.data, fmt)}`).join('\n\n');
      }
      case 'stegolsb': {
        const rs = T.stegolsbDecode(img, numLsb && numLsb !== 'auto' && numLsb !== 'utf32' ? int(numLsb, 1) : 'auto');
        if (!rs.length) return 'Error: no plausible size tag for any LSB count';
        return rs.map((r) => `${r.variant}, ${r.length} bytes:\n${bytesOut(r.data, fmt)}`).join('\n\n');
      }
      default: return `Error: unknown format "${t}"`;
    }
  } catch (e) { return E(e); }
}

export async function opToolWordlist(input, tool, wordlist, outFmt) {
  try {
    const img = loadImg(input);
    const words = parseWordlist(wordlist, true);
    const map = { 'openstego-lsb': 'openstego', 'openstego-random': 'openstego-random', stegpy: 'stegpy', cloacked: 'cloacked' };
    const t = map[tool || 'openstego-lsb'];
    if (!t) return 'Error: password attempts are available for the OPENSTEGO (sequential/random), stegv3 and AES-CBC blob formats';
    const r = await T.toolPasswordAttack(img, t, words, {});
    const imp = (r.implausible || []).length ? `\nPadding-valid but implausible candidates (rejected): ${r.implausible.map((x) => JSON.stringify(x.password)).join(', ')}` : '';
    if (!r.found.length) return `No password found (${r.done} of ${r.total} candidates tried${r.cancelled ? ', cancelled' : ''}).${imp}`;
    const f = r.found[0];
    return `Password found: ${JSON.stringify(f.password)} after ${r.done} attempts${f.result.why ? ' (' + f.result.why + ')' : ''}${imp}\n\n${bytesOut(f.result.data, outFmt || 'auto')}`;
  } catch (e) { return E(e); }
}

// ---------------------------------------------------------------------------
// Structure
// ---------------------------------------------------------------------------

export function opIhdrRepair(input, maxDim) {
  try {
    const b = inputBytes(input);
    const r = S.ihdrRepair(b, { maxDim: int(maxDim, 8192), bruteMax: Math.min(int(maxDim, 8192), 4096) });
    const lines = [title('PNG IHDR Repair'), `Declared: ${r.declared.width} x ${r.declared.height}, depth ${r.depth}, colour type ${r.colorType}, interlace ${r.interlace}`, `Stored IHDR CRC: ${r.storedCrc.toString(16).padStart(8, '0')} (${r.crcOk ? 'matches' : 'does NOT match'} the declared header)`, `Inflated IDAT length: ${r.inflatedLength}`, ''];
    if (!r.candidates.length) lines.push('No candidate dimensions found (CRC brute force and IDAT length both failed).');
    for (const c of r.candidates) lines.push(`  ${c.width} x ${c.height}  CRC ${c.crcMatch ? 'match' : 'no'}  filter bytes ${c.filterBytesValid == null ? 'n/a' : c.filterBytesValid ? 'valid' : 'invalid'}  (${c.source})`);
    if (r.fixed) lines.push('', `Repaired PNG (${r.best.width} x ${r.best.height}${r.best.crcMatch ? '' : ', CRC recomputed'}):`, 'data:image/png;base64,' + bytesOut(r.fixed, 'base64'));
    else if (r.crcOk) lines.push('', 'Header is consistent; no repair needed.');
    return lines.join('\n');
  } catch (e) { return E(e); }
}

export function opPngDataAnomalies(input, part, outFmt) {
  try {
    const img = loadImg(input);
    if (img.format !== 'png') return 'Error: PNG input expected';
    const a = S.pngDataAnomalies(img);
    if (part === 'idat-tail') return a.idatTail.length ? bytesOut(a.idatTail, outFmt || 'hex') : 'Error: no bytes after the end of the zlib stream';
    if (part === 'after-iend') return img.trailing.length ? bytesOut(img.trailing, outFmt || 'hex') : 'Error: no data after IEND';
    if (part === 'extra-inflated') return a.extraInflated.length ? bytesOut(a.extraInflated, outFmt || 'hex') : 'Error: no inflated bytes beyond height x (row bytes + 1)';
    const lines = [title('PNG Image-Data Anomalies'), `IDAT chunks: ${a.idatChunks.length} (${a.idatChunks.map((c) => c.length).join(', ')} bytes)`, `Inflated: ${a.inflated} bytes, expected ${a.expected}`, `zlib stream: ${a.inflateError ? 'ERROR ' + a.inflateError : 'complete'}`, `Bytes inside IDAT after the zlib stream end: ${a.idatTail.length}`, `Inflated bytes beyond the image rows: ${a.extraInflated.length}`, `Chunks with bad CRC: ${a.badCrc.join(', ') || 'none'}`, ''];
    if (a.idatTail.length) lines.push('After zlib end: ' + preview(a.idatTail));
    if (a.extraInflated.length) lines.push('Extra inflated: ' + preview(a.extraInflated));
    if (img.badRows.length) lines.push(`Rows with invalid filter type or truncated data: ${img.badRows.length}`);
    for (const c of a.otherChunks) lines.push(`Chunk ${c.type} @${c.offset} ${c.length} bytes${c.crcOk ? '' : ' BAD CRC'}: ${textChunk(c) ?? preview(c.data, 64)}`);
    lines.push(img.trailing.length ? `Data after IEND: ${img.trailing.length} bytes ${preview(img.trailing, 64)}` : 'Data after IEND: none');
    return lines.join('\n');
  } catch (e) { return E(e); }
}

export function opFilterChannel(input, outFmt) {
  try {
    const img = loadImg(input);
    if (img.format !== 'png') return 'Error: PNG input expected';
    const r = S.filterByteChannel(img);
    const lines = [title('PNG Filter-Byte Channel'), `Rows: ${r.count}`, `Histogram: ${Object.entries(r.histogram).map(([k, v]) => `${k} ${v}`).join(', ')}`, r.invalidRows.length ? `Rows with invalid filter values (> 4): ${r.invalidRows.length} - strong sign of data written into filter bytes` : 'All filter values are valid (0..4)', ''];
    for (const it of r.interpretations) lines.push(`[${it.score}] ${it.name}: ${outFmt && outFmt !== 'auto' ? bytesOut(it.bytes, outFmt) : preview(it.bytes, 120)}`);
    return lines.join('\n');
  } catch (e) { return E(e); }
}

export function opTransparentRgb(input, mode, outFmt) {
  try {
    const img = loadImg(input);
    const r = S.transparentRgb(img);
    if (r.note) return 'Error: ' + r.note;
    if (mode === 'image') return img8(r.width, r.height, r.opaqueRgba);
    if (mode === 'rgb-stream') return bytesOut(r.rgbStream, outFmt || 'hex');
    if (mode === 'lsb-stream') return bytesOut(r.lsbStream, outFmt || 'hex');
    const verdict = !r.transparent ? 'no fully transparent pixels' : !r.differingFromDominant ? 'uniform colour under transparency (nothing hidden)' : r.shapes ? `${r.components} connected shape(s) (largest ${r.largestComponent} pixels, contrast ${r.maxContrast}) are hidden under alpha 0 - view with alpha removed` : `non-uniform colour under transparency (${r.differingFromDominant} pixels differ from the dominant colour, contrast ${r.maxContrast}) - view with alpha removed`;
    return [title('RGB Under Transparent Pixels'), `Fully transparent pixels: ${r.transparent}`, `with non-zero RGB: ${r.withNonZeroRgb}`, `distinct colours among them: ${r.distinctColours}`, `Verdict: ${verdict}`, '', 'RGB stream: ' + preview(r.rgbStream), 'LSB stream: ' + preview(r.lsbStream)].join('\n');
  } catch (e) { return E(e); }
}

export function opLowBytes16(input, mode, outFmt) {
  try {
    const img = loadImg(input);
    const r = S.lowBytes16(img);
    if (r.error) return 'Error: ' + r.error;
    if (mode === 'image') return img8(r.width, r.height, r.lowRgba);
    if (mode === 'stream') return bytesOut(r.lowStream, outFmt || 'hex');
    if (mode === 'lsb-stream') return bytesOut(r.lsbStream, outFmt || 'hex');
    return [title('16-bit Sample Low Bytes'), `Samples where low byte equals high byte (typical of 8-bit sources scaled up): ${(r.lowEqualsHigh * 100).toFixed(1)}%`, 'Low-byte stream: ' + preview(r.lowStream), 'LSB of low bytes: ' + preview(r.lsbStream)].join('\n');
  } catch (e) { return E(e); }
}

export function opApngFrames(input, frame) {
  try {
    const b = inputBytes(input);
    const r = S.apngFrames(b);
    if (frame !== '' && frame != null && frame !== 'report') { const f = r.frames[int(frame, 0)]; if (!f) return `Error: frame ${frame} does not exist (${r.frames.length} frames)`; if (!f.rgba) return 'Error: ' + f.error; return img8(f.width, f.height, f.rgba); }
    const lines = [title('APNG Frames'), `Declared frames: ${r.declaredFrames ?? 'no acTL (not animated)'}, plays: ${r.plays ?? '-'}, frames found: ${r.frames.length}`, `Default image part of animation: ${yes(r.defaultImageInAnimation)}`, ''];
    for (const f of r.frames) lines.push(`  seq ${f.seq}: ${f.width}x${f.height} at (${f.x},${f.y}) delay ${f.delayNum}/${f.delayDen || 100} dispose ${f.dispose} blend ${f.blend} data ${f.dataBytes} bytes${f.error ? ' DECODE ERROR ' + f.error : ''}`);
    for (const n of r.notes) lines.push('Note: ' + n);
    if (r.frames.length > 1) lines.push('', 'Delay numerators as bytes: ' + preview(r.delayBytes));
    return lines.join('\n');
  } catch (e) { return E(e); }
}

export function opGifFrames(input, frame, outFmt) {
  try {
    const gif = decodeGif(inputBytes(input));
    if (frame && frame !== 'report') {
      if (/^ext\d+$/.test(frame)) { const ex = gif.extensions.filter((e) => e.kind !== 'graphic-control')[+frame.slice(3)]; return ex ? bytesOut(ex.data, outFmt || 'auto') : 'Error: no such extension'; }
      const comp = S.gifComposite(gif); const k = int(frame, 0);
      if (!comp[k]) return `Error: frame ${frame} does not exist (${comp.length} frames)`;
      return img8(gif.width, gif.height, comp[k]);
    }
    const r = S.gifReport(gif);
    const lines = [title('GIF Frames and Extensions'), `${r.version} ${r.width}x${r.height}, global palette ${r.globalPalette} entries, ${r.frames.length} frame(s)`, ''];
    for (const f of r.frames) lines.push(`  frame ${f.index} @${f.offset}: ${f.width}x${f.height} at (${f.left},${f.top}) delay ${f.delay ?? '-'} disposal ${f.disposal ?? '-'} transparent ${f.transparentIndex ?? '-'} local palette ${f.localPalette || 'no'} interlaced ${yes(f.interlaced)} LZW ${f.lzwBytes} bytes`);
    r.extensions.forEach((x, i) => lines.push(`  ext${i}: ${x.kind}${x.identifier ? ' "' + x.identifier + '"' : ''} @${x.offset} ${x.length} bytes: ${preview(x.data || new Uint8Array(0), 100)}`));
    if (r.channels.length) { lines.push('', 'Frame timing channels:'); for (const c of r.channels) lines.push(`  [${c.score}] ${c.name}: ${preview(c.bytes, 80)}`); }
    for (const n of r.notes) lines.push('Note: ' + n);
    return lines.join('\n');
  } catch (e) { return E(e); }
}

export function opPaletteInspect(input, remap, remapArg) {
  try {
    const img = loadImg(input);
    if (remap && remap !== 'report') return img8(img.width, img.height, S.paletteRemap(img, remap, remapArg));
    const r = S.paletteAnalysis(img);
    if (r.error) return 'Error: ' + r.error;
    const lines = [title('Palette Inspector'), `Entries: ${r.entries}, used: ${r.usedEntries}, out-of-range indices: ${r.outOfRange}`, `Sorted by RGB value: ${(r.rgbSortedFraction * 100).toFixed(0)}% of steps ascending; by luminance: ${(r.luminanceSortedFraction * 100).toFixed(0)}%`, `Duplicate colours: ${r.duplicates.length ? r.duplicates.map((l) => l.join('=')).join(', ') : 'none'}`, ''];
    if (r.unused.length) lines.push(`Unused entries (${r.unused.length}): bytes ${preview(r.unusedBytes, 120)}`);
    if (r.duplicateIndexBits) lines.push(`Duplicate-index choice channel (${r.duplicateIndexBits} bits): ${preview(r.duplicateIndexStream)}`);
    if (r.localPalettes) for (const l of r.localPalettes) lines.push(`Frame ${l.frame} local palette: ${l.entries} entries, identical to global ${yes(l.identicalToGlobal)}, same colours reordered ${yes(l.sameColoursReordered)}`);
    lines.push('', 'index  R   G   B   A  uses');
    for (const e of r.list) lines.push(`${String(e.index).padStart(5)} ${String(e.r).padStart(3)} ${String(e.g).padStart(3)} ${String(e.b).padStart(3)} ${String(e.a).padStart(3)}  ${e.used}`);
    return lines.join('\n');
  } catch (e) { return E(e); }
}

export function opPaletteIndexLsb(input, order, scan, outFmt) {
  try { const img = loadImg(input); const r = S.paletteIndexLsb(img, order || 'luminance', scan || 'xy'); return OUT(r.msbFirst, outFmt || 'auto', 'fewer than 8 pixels'); } catch (e) { return E(e); }
}

export function opGifPermutation(input, password, compressed, v1, outFmt) {
  try {
    const gif = decodeGif(inputBytes(input));
    const r = S.gifPermutationDecode(gif, { password: password || null, compressed: bool(compressed), v1: bool(v1) });
    if (r.error && !r.bytes.length) return 'Error: ' + r.error;
    return [title('Colour-Map Order Decode'), `Unique colours: ${r.uniqueColours}, capacity ${r.capacityBits} bits, message bits ${r.messageBits}`, r.error ? 'Warning: ' + r.error : '', '', bytesOut(r.bytes, outFmt || 'auto')].join('\n');
  } catch (e) { return E(e); }
}

export function opBmpStructure(input, part, outFmt) {
  try {
    const b = inputBytes(input);
    const bmp = decodeBmp(b);
    const r = S.bmpStructure(bmp, b);
    const parts = { gap: r.gap && r.gap.data, trailing: r.trailing, padding: r.paddingStream, 'unused-bits': r.unusedBitsStream, 'palette-reserved': r.paletteReserved, 'fourth-byte': r.fourthByteStream };
    if (part && part !== 'report') { const d = parts[part]; return d && d.length ? bytesOut(d, outFmt || 'hex') : `Error: no ${part} data in this BMP`; }
    const lines = [title('BMP Structure'), `${r.width}x${r.height}, ${r.bitCount} bpp, compression ${r.compression}, DIB header ${r.dibSize} bytes, ${r.topDown ? 'top-down' : 'bottom-up'}, pixel data at ${r.pixelOffset}`, ''];
    for (const [k, d] of Object.entries(parts)) if (d && d.length) lines.push(`${k}: ${d.length} bytes ${preview(d, 80)}`);
    if (r.rle) lines.push(`RLE escapes: ${JSON.stringify(r.rle.escapes)}`);
    lines.push('', ...(r.notes.length ? r.notes.map((n) => 'Note: ' + n) : ['No structural anomalies.']));
    return lines.join('\n');
  } catch (e) { return E(e); }
}

export function opTiffUnreferenced(input, gapIndex, outFmt) {
  try {
    const r = S.tiffUnreferenced(inputBytes(input));
    if (gapIndex !== '' && gapIndex != null && gapIndex !== 'report') { const g = r.gaps[int(gapIndex, 0)]; return g ? bytesOut(g.data, outFmt || 'hex') : 'Error: no such region'; }
    const lines = [title('TIFF Unreferenced Regions'), `${r.littleEndian ? 'little' : 'big'}-endian, ${r.ifds} IFD(s), ${r.regions} referenced regions`, ''];
    if (!r.gaps.length) lines.push('Every byte is referenced by the header, an IFD, a tag value or a strip/tile.');
    r.gaps.forEach((g, i) => lines.push(`  region ${i}: ${g.start}..${g.end} (${g.length} bytes)${g.trailing ? ' after the last structure' : ''}: ${preview(g.data, 80)}`));
    for (const w of r.warnings) lines.push('Warning: ' + w);
    return lines.join('\n');
  } catch (e) { return E(e); }
}

export function opPvdExtract(input, table, channel, traversal, bitOrder, outFmt) {
  try { const img = loadImg(input); const r = S.pvdExtract(img, { table: table || 'wu-tsai-6', channel: channel || 'gray', traversal: traversal || 'raster' }); return OUT(bitOrder === 'lsb' ? r.lsbFirst : r.msbFirst, outFmt || 'auto', 'fewer than 8 bits carried by the pixel pairs'); } catch (e) { return E(e); }
}

// ---------------------------------------------------------------------------
// Piet
// ---------------------------------------------------------------------------

export function opPietRun(input, stdin, maxSteps, trace, unknown, codelSize, arithmetic) {
  try {
    const img = loadImg(input);
    const r = P.pietRun(img, { input: stdin || '', maxSteps: int(maxSteps, 100000), trace: bool(trace), unknown: unknown || 'white', codelSize: int(codelSize, 0), arithmetic: arithmetic || 'spec' });
    const lines = [title('Piet Interpreter'), `Grid ${r.gridWidth}x${r.gridHeight} codels, codel size ${r.codelSize}, Piet colours on ${(r.pietFraction * 100).toFixed(1)}% of pixels (${r.coloursUsed} hues/lightnesses used) - ${r.likelyPiet ? 'looks like a Piet program' : 'does not look like a Piet program'}`, `Steps: ${r.steps}, stopped: ${r.terminated}`, `Stack at end (top first): [${r.stack.slice().reverse().join(' ')}]`, '', 'Output:', r.output];
    if (r.trace) lines.push('', 'Trace:', ...r.trace);
    return lines.join('\n');
  } catch (e) { return E(e); }
}

// ---------------------------------------------------------------------------
// Detectors
// ---------------------------------------------------------------------------

export function opFusionDetect(input, threshold) {
  try {
    const img = loadImg(input);
    const r = Dt.fusionDetect(img, { threshold: num(threshold, 0.345), fileLength: inputBytes(input).length });
    const f = (v) => (Number.isFinite(v) ? v.toFixed(4) : 'n/a');
    return [title('LSB Detector Fusion'), `Primary Sets: ${f(r.primarySets)}`, `Sample Pairs (R,G,B mean): ${f(r.samplePairs)}`, `Chi-square mean p-value: ${f(r.chiSquare)}`, `RS (R,G,B mean): ${f(r.rs)}`, `Fusion (mean): ${f(r.fusion)} vs threshold ${r.threshold}`, `Verdict: ${Dt.verdictFor(r.fusion, r.threshold)}`, `Estimated payload if stego: ${r.estimatedBytes} bytes`, 'Measured: threshold 0.345 gives about 5% false positives on 295 photographic tiles (detects 97% at 50% LSB replacement, 38% at 25%); the originally documented 0.2 flags 11% (independent test set) to 27% (ours) of clean images.'].join('\n');
  } catch (e) { return E(e); }
}

export function opWsEstimate(input) {
  try {
    const img = loadImg(input);
    const r = Dt.wsDetect(img);
    const f = (v) => (Number.isFinite(v) ? v.toFixed(4) : 'n/a');
    return [title('Weighted-Stego Payload Estimate'), `R: ${f(r.r)}  G: ${f(r.g)}  B: ${f(r.b)}`, `Mean estimated LSB-replacement rate: ${f(r.mean)}`, `Texture: ${(r.texture.textured * 100).toFixed(0)}% of pixels textured, ${(r.texture.saturated * 100).toFixed(0)}% saturated`,
      `Verdict (threshold ${Dt.THRESHOLDS.ws}): ${r.applicable ? Dt.verdictFor(r.mean, Dt.THRESHOLDS.ws) : 'not applicable: image has too little texture (flat, synthetic or saturated content gives unreliable estimates)'}`,
      'Measured false positives: 1.4% on our 295 photographic tiles, 4.4% on an independent set of natural photos, about 35% on synthetic images (now excluded by the texture check). Detects 76% at 10% and 98% at 25% LSB replacement; it also reacts, more weakly, to +-1 embedding.'].join('\n');
  } catch (e) { return E(e); }
}

export function opLsbmDetect(input) {
  try {
    const img = loadImg(input);
    const r = Dt.lsbmDetect(img);
    return [title('LSB Matching Indicator (calibrated HCF centre of mass)'), `R ratio ${r.r.ratio.toFixed(4)}, G ${r.g.ratio.toFixed(4)}, B ${r.b.ratio.toFixed(4)}`, `Mean ratio: ${r.meanRatio.toFixed(4)} (lower = smoother histogram than the calibration image)`, `Verdict (below ${Dt.THRESHOLDS.lsbmRatio}): ${Dt.verdictFor(r.meanRatio, Dt.THRESHOLDS.lsbmRatio, false)}`, 'Measured on 295 small photographic tiles: weak indicator (5% false positives, 12% detection even at 100% +-1 embedding); use only as supporting evidence.'].join('\n');
  } catch (e) { return E(e); }
}

export function opPaletteDetect(input) {
  try {
    const img = loadImg(input);
    if (img.colorType !== 'palette') return 'Error: palette image expected';
    const r = Dt.paletteDetect(img.format === 'gif' ? img.frames[0].indices : img.samples, img.palette);
    return [title('Palette Steganalysis'), `Chi-square p on luminance-sorted index pairs: ${Number.isFinite(r.sortedIndexChiP) ? r.sortedIndexChiP.toFixed(4) : 'n/a'} (high = pairs equalised, typical of sorted-palette LSB embedding)`, `Used colours: ${r.usedColours}, close colour pairs (all channels within 1): ${r.closePairs} (ratio ${r.closeRatio.toFixed(5)})`, `Verdict: ${r.sortedIndexChiP > 0.5 ? 'consistent with full-capacity sorted-palette LSB embedding' : 'no evidence of sorted-palette LSB embedding (low-rate embedding is not detectable this way)'}`, 'Measured on 120 quantised photographic covers: 0.8% false positives, 98% detection at 100% and 9% at 50% embedding.'].join('\n');
  } catch (e) { return E(e); }
}

export function opLsbMap(input, mode, block, nBits) {
  try {
    const img = loadImg(input);
    if (mode === 'sum') return img8(img.width, img.height, Dt.lsbSumMap(img, Math.max(1, Math.min(8, int(nBits, 1)))));
    const r = Dt.lsbBlockMap(img, Math.max(1, int(block, 8)));
    return img8(img.width, img.height, r.rgba);
  } catch (e) { return E(e); }
}

// ---------------------------------------------------------------------------
// Text
// ---------------------------------------------------------------------------

export function opStegcloakReveal(input, password) {
  try {
    const r = X.stegcloakReveal(String(input ?? ''), password || '');
    if (r.error) return 'Error: ' + r.error + (r.encrypted ? ` (encrypted ${yes(r.encrypted)}, integrity tag ${yes(r.integrity)})` : '');
    if (r.encrypted && !r.integrity && !plausiblePlaintext(new TextEncoder().encode(r.text)).ok) return 'Error: decrypted and decompressed, but the result is not plausible text (no integrity tag in this stream, so a wrong password cannot be rejected otherwise)';
    return r.text;
  } catch (e) { return E(e); }
}

export function opZeroWidthBrute(input, maxAlphabet) {
  try {
    const r = X.zeroWidthBrute(String(input ?? ''), { maxAlphabet: int(maxAlphabet, 6) });
    if (!r.symbolsFound.length && !r.special.length) return 'Error: no invisible characters found';
    const lines = [title('Zero-Width Brute Force')];
    for (const sp of r.special) lines.push(`[${sp.score}] ${sp.kind}, ${sp.symbols} characters: ${JSON.stringify(sp.text)}`);
    if (!r.symbolsFound.length) return lines.join('\n');
    lines.push(`Invisible symbols: ${r.symbolsFound.map((s) => `${s.codePoint} x${s.count}`).join(', ')} (${r.total} total)`, `Decodings tried and kept (distinct outputs): ${r.results.length}`, '');
    for (const c of r.results.filter((x) => x.score >= 30)) lines.push(`[${c.score}] base ${c.base}, digits ${c.alphabet.join(',')}${c.separator ? ', separator ' + c.separator : ''}, ${c.order}: ${c.text != null ? JSON.stringify(c.text) : preview(c.bytes)}`);
    if (!r.results.some((x) => x.score >= 30)) lines.push('No decoding scored as text or a known file type; best: ' + (r.results[0] ? preview(r.results[0].bytes) : '-'));
    return lines.join('\n');
  } catch (e) { return E(e); }
}

export function opSnowDecode(input, password, compressed) {
  try {
    const r = X.snowDecode(String(input ?? ''), { password: password || null, compressed: compressed === 'yes' ? true : compressed === 'no' ? false : 'auto' });
    if (r.error) return 'Error: ' + r.error;
    const best = r.candidates[0];
    const lines = [title('Trailing-Whitespace Decode (3 bits per space run)'), `Bits read: ${r.bits}`, ...r.warnings.map((w) => 'Warning: ' + w)];
    for (const c of r.candidates) lines.push(`${c === best ? 'Best' : 'Also'}: compression ${yes(c.compressed)}, residual ${c.residualBits} bits${c.error ? ', ' + c.error : ''}: ${c.text != null ? JSON.stringify(c.text) : preview(c.bytes)}`);
    return lines.join('\n');
  } catch (e) { return E(e); }
}

export function opBaconText(input, carrier) {
  try {
    const r = X.baconSweep(String(input ?? ''), carrier && carrier !== 'all' ? [carrier] : undefined);
    if (!r.length) return 'Error: no two-valued letter attribute found (case, markdown/HTML styling, mathematical letters or A/B)';
    return [title('Bacon Cipher in Text Attributes'), ...r.map((c) => `[${c.score}] ${c.carrier}, ${c.variant}-letter, ${c.mapping}, ${c.letters} letters${c.leftover ? ` (${c.leftover} left over)` : ''}: ${c.text}${c.words && c.words.length ? '  words: ' + c.words.join(' ') : ''}`)].join('\n');
  } catch (e) { return E(e); }
}

export function opAcrosticSweep(input, maxN, minScore) {
  try {
    const r = X.acrosticSweep(String(input ?? ''), { maxN: int(maxN, 4) });
    const ms = int(minScore, 0);
    const desc = (c) => (c.unit === 'letter' ? `${c.position}, starting at letter ${c.offset + 1}` : `${c.position} of each ${c.unit}${c.step > 1 ? ` (every ${c.step}, from ${c.unit} ${c.offset + 1})` : ''}`);
    return [title('Acrostic / Null-Cipher Sweep'), ...r.filter((c) => c.score >= ms).map((c) => `[${c.score}] ${desc(c)}: ${c.readReversed ? c.reversed + ' (read backwards)' : c.text}${c.words && c.words.length ? '  words: ' + c.words.join(' ') : ''}`)].join('\n');
  } catch (e) { return E(e); }
}

export function opWhitespaceChannels(input) {
  try {
    const r = X.whitespaceChannels(String(input ?? ''));
    if (!r.length) return 'Error: no whitespace or line-ending channel with at least 8 bits found';
    return [title('Whitespace / Line-Ending Bit Channels'), ...r.map((c) => `[${c.score}] ${c.channel}, ${c.order}, ${c.bits} bits: ${c.text != null && c.score > 30 ? JSON.stringify(c.text) : preview(c.bytes, 80)}`)].join('\n');
  } catch (e) { return E(e); }
}

export function opHomoglyphChannel(input, mode) {
  try {
    if (!mode || mode === 'auto') {
      const a = X.homoglyphAuto(String(input ?? ''));
      if (!a.length) return 'No lookalike substitutions found.';
      return [title('Homoglyph Bit Channel (all lookalike sets)'), ...a.slice(0, 12).map((c) => `[${c.score}] set ${c.set}, ${c.mode === 'all' ? 'every Latin letter' : 'letters with a lookalike'} (${c.substitutions} substitutions, ${c.bits} bits), ${c.order}: ${c.text != null ? JSON.stringify(c.text) : preview(c.bytes)}`)].join('\n');
    }
    const [m2, set] = String(mode).split(':');
    const r = X.homoglyphChannel(String(input ?? ''), m2, set || 'all');
    if (!r.substitutions.length) return 'No lookalike substitutions found.';
    return [title('Homoglyph Bit Channel'), `Lookalike characters: ${r.substitutions.length}, bits read: ${r.bits}`, ...r.substitutions.map((s) => `  index ${s.index}: ${s.char} ${s.cp} looks like ${s.lookalikeOf}`), '', ...r.candidates.map((c) => `[${c.score}] ${c.order}: ${c.text != null ? JSON.stringify(c.text) : preview(c.bytes)}`)].join('\n');
  } catch (e) { return E(e); }
}

export function opHtmlHidden(input) {
  try {
    const r = X.htmlHiddenText(String(input ?? ''));
    const lines = [title('HTML / CSS Hidden Text Finder'), `Candidates: ${r.candidates.length}`, ''];
    for (const c of r.candidates) lines.push(`* ${c.kind}: ${c.reason}${c.offset >= 0 ? ' @' + c.offset : ''}${c.text ? '\n    ' + JSON.stringify(c.text) : ''}`);
    if (r.attributeOrders.length) { lines.push('', 'Attribute order varies for the same attribute set (possible order channel):'); for (const o of r.attributeOrders) lines.push(`  <${o.tag}> {${o.attributes}}: ${o.orderings.map((x) => `"${x.order}" x${x.count}`).join(', ')}`); }
    return lines.join('\n');
  } catch (e) { return E(e); }
}

// ---------------------------------------------------------------------------
// Catalogue entries
// ---------------------------------------------------------------------------

const CI = 'stego_tools', CT = 'stego';
export const OPS = [
  { id: 'lsb_bitfield_extract', name: 'Bit-Field Extract', category: CI, func: opBitfieldExtract, params: ['stegpxSpec', 'stegpxBits', 'stegpxStep', 'stegpxOffset', 'stegpxShift', 'stegpxInvert', 'stegpxLimit', 'stegpxPadding', 'stegpxSampleMode', 'stegpxStripZeros', 'stegpxOutput'] },
  { id: 'lsb_sweep_ranked', name: 'LSB Sweep (Ranked)', category: CI, func: opLsbSweep, params: ['stegpxOrders', 'stegpxChannelSet', 'stegpxSweepBits', 'stegpxPrime', 'stegpxSweepLimit', 'stegpxMinScore', 'stegpxPaletteIndex'] },
  { id: 'stego_format_detect', name: 'Embedding Format Detector', category: CI, func: opToolDetect, params: ['stegpxPassword'] },
  { id: 'stego_format_extract', name: 'Embedding Format Extract', category: CI, func: opToolExtract, params: ['stegpxTool', 'stegpxPassword', 'stegpxGenerator', 'stegpxGeneratorArg', 'stegpxShift', 'stegpxNumLsb', 'stegpxOutput'] },
  { id: 'stego_format_wordlist', name: 'Embedding Format Password Attack', category: CI, func: opToolWordlist, params: ['stegpxTool', 'stegpxWordlist', 'stegpxOutput'] },
  { id: 'png_ihdr_repair', name: 'PNG IHDR Repair', category: CI, func: opIhdrRepair, params: ['stegpxMaxDim'] },
  { id: 'png_idat_anomalies', name: 'PNG Image-Data Anomalies', category: CI, func: opPngDataAnomalies, params: ['stegpxPngPart', 'stegpxOutput'] },
  { id: 'png_filter_channel', name: 'PNG Filter-Byte Channel', category: CI, func: opFilterChannel, params: ['stegpxOutput'] },
  { id: 'alpha_hidden_rgb', name: 'RGB Under Transparency', category: CI, func: opTransparentRgb, params: ['stegpxAlphaMode', 'stegpxOutput'] },
  { id: 'png16_low_bytes', name: '16-bit Low Bytes', category: CI, func: opLowBytes16, params: ['stegpxLowMode', 'stegpxOutput'] },
  { id: 'apng_frames', name: 'APNG Frames', category: CI, func: opApngFrames, params: ['stegpxFrame'] },
  { id: 'gif_frames_inspect', name: 'GIF Frames and Extensions', category: CI, func: opGifFrames, params: ['stegpxFrame', 'stegpxOutput'] },
  { id: 'palette_inspect', name: 'Palette Inspector', category: CI, func: opPaletteInspect, params: ['stegpxRemap', 'stegpxRemapArg'] },
  { id: 'palette_index_lsb', name: 'Palette Index LSB', category: CI, func: opPaletteIndexLsb, params: ['stegpxPaletteOrder', 'stegpxScan', 'stegpxOutput'] },
  { id: 'gif_colormap_order_decode', name: 'GIF Colour-Map Order Decode', category: CI, func: opGifPermutation, params: ['stegpxPassword', 'stegpxCompressed', 'stegpxV1', 'stegpxOutput'] },
  { id: 'bmp_structure', name: 'BMP Structure and Hidden Areas', category: CI, func: opBmpStructure, params: ['stegpxBmpPart', 'stegpxOutput'] },
  { id: 'tiff_unreferenced', name: 'TIFF Unreferenced Regions', category: CI, func: opTiffUnreferenced, params: ['stegpxGapIndex', 'stegpxOutput'] },
  { id: 'pvd_extract', name: 'PVD Extract', category: CI, func: opPvdExtract, params: ['stegpxPvdTable', 'stegpxPvdChannel', 'stegpxPvdTraversal', 'stegpxBitOrder', 'stegpxOutput'] },
  { id: 'piet_run', name: 'Piet Interpreter', category: CI, func: opPietRun, params: ['stegpxPietInput', 'stegpxMaxSteps', 'stegpxTrace', 'stegpxUnknown', 'stegpxCodelSize', 'stegpxArithmetic'] },
  { id: 'lsb_fusion_detect', name: 'LSB Detector Fusion', category: CI, func: opFusionDetect, params: ['stegpxThreshold'] },
  { id: 'ws_payload_estimate', name: 'Weighted-Stego Estimate', category: CI, func: opWsEstimate, params: [] },
  { id: 'lsbm_hcf_detect', name: 'LSB Matching Indicator', category: CI, func: opLsbmDetect, params: [] },
  { id: 'palette_stego_detect', name: 'Palette Steganalysis', category: CI, func: opPaletteDetect, params: [] },
  { id: 'lsb_heat_map', name: 'LSB Heat Map', category: CI, func: opLsbMap, params: ['stegpxMapMode', 'stegpxBlock', 'stegpxMapBits'] },
  { id: 'zw6_reveal', name: 'Six-Symbol Zero-Width Reveal', category: CT, func: opStegcloakReveal, params: ['stegpxPassword'] },
  { id: 'zero_width_brute', name: 'Zero-Width Brute Force', category: CT, func: opZeroWidthBrute, params: ['stegpxMaxAlphabet'] },
  { id: 'whitespace_runs_decode', name: 'Trailing-Whitespace Runs Decode', category: CT, func: opSnowDecode, params: ['stegpxPassword', 'stegpxSnowCompressed'] },
  { id: 'bacon_text_attributes', name: 'Bacon in Text Attributes', category: CT, func: opBaconText, params: ['stegpxBaconCarrier'] },
  { id: 'acrostic_sweep', name: 'Acrostic / Null-Cipher Sweep', category: CT, func: opAcrosticSweep, params: ['stegpxMaxN', 'stegpxMinScore'] },
  { id: 'whitespace_bit_channels', name: 'Whitespace Bit Channels', category: CT, func: opWhitespaceChannels, params: [] },
  { id: 'homoglyph_bit_channel', name: 'Homoglyph Bit Channel', category: CT, func: opHomoglyphChannel, params: ['stegpxHomoglyphMode'] },
  { id: 'html_hidden_text', name: 'HTML Hidden Text Finder', category: CT, func: opHtmlHidden, params: [] },
];

const sel = (label, description, options, dflt) => ({ type: 'select', label, description, options: options.map((o) => (typeof o === 'string' ? { value: o, label: o } : o)), default: dflt });
export const PARAMS = {
  stegpxSpec: { type: 'string', label: 'Spec', description: 'bits,channels,bit order,pixel order[,prime] e.g. b1,rgb,lsb,xy or r3g2b3,msb,Yx or b1,lsb,bY (raw row bytes)', default: 'b1,rgb,lsb,xy', placeholder: 'b1,rgb,lsb,xy' },
  stegpxBits: { type: 'string', label: 'Bits override', description: 'Count 1-16, mask (0x88 or 00001110) or list:7,0; empty uses the spec', default: '' },
  stegpxStep: { type: 'number', label: 'Step', description: 'Take every Nth pixel or byte', default: 1 },
  stegpxOffset: { type: 'number', label: 'Offset', description: 'Skip this many pixels or bytes first', default: 0 },
  stegpxShift: { type: 'number', label: 'Shift / skip', description: 'Bit-field extract: zero bits prepended; generator formats: generator values skipped', default: 0 },
  stegpxInvert: { type: 'boolean', label: 'Invert', description: 'XOR the output with 0xFF', default: false },
  stegpxLimit: { type: 'number', label: 'Byte limit', description: 'Stop after this many bytes (0 = whole image)', default: 0 },
  stegpxPadding: { type: 'boolean', label: 'Include row padding', description: 'Byte orders: include BMP row padding bytes', default: true },
  stegpxSampleMode: sel('Samples', 'Channel values: colours (palette resolved) or raw palette indices', [{ value: 'color', label: 'Colour values' }, { value: 'index', label: 'Palette index' }], 'color'),
  stegpxStripZeros: { type: 'boolean', label: 'Strip trailing zeros', description: 'Remove trailing 0x00 bytes', default: true },
  stegpxOutput: sel('Output', 'Format of extracted data', OUTPUT_OPTIONS, 'auto'),
  stegpxOrders: { type: 'string', label: 'Pixel orders', description: 'all, auto, or a list such as xy,yx,bY', default: 'all' },
  stegpxChannelSet: { type: 'string', label: 'Channel set', description: 'default, permutations, or a list such as rgb,bgr,r3g2b3', default: 'default' },
  stegpxSweepBits: { type: 'string', label: 'Bits', description: 'Bit counts or masks to try, e.g. 1-8 or 1,2,0x88', default: '1-8' },
  stegpxPrime: sel('Prime pixels', 'Also try prime-indexed pixels only', ['both', 'no', 'yes'], 'both'),
  stegpxSweepLimit: { type: 'number', label: 'Bytes examined', description: 'Bytes extracted per configuration for scoring', default: 256 },
  stegpxMinScore: { type: 'number', label: 'Minimum score', description: 'Show results scoring at least this', default: 30 },
  stegpxPaletteIndex: { type: 'boolean', label: 'Palette index channel', description: 'For indexed images also sweep the raw index (channel i)', default: true },
  stegpxPassword: { type: 'string', label: 'Password', description: 'Password for encrypted or password-seeded formats (empty = none)', default: '' },
  stegpxTool: sel('Format', 'Embedding layout to decode', [
    { value: 'openstego-lsb', label: 'OPENSTEGO header, sequential LSB' }, { value: 'openstego-random', label: 'OPENSTEGO header, random LSB (password seed)' },
    { value: 'stegpy', label: 'stegv3 header (optional PBKDF2 + Fernet)' }, { value: 'stegano-lsb', label: '"N:" length prefix, generator pixel order' },
    { value: 'stegano-red', label: 'Red channel length + characters' }, { value: 'stegano-exif', label: 'EXIF ImageDescription zlib(base64)' },
    { value: 'cloacked', label: '4-byte length + AES-256-CBC (SHA-256 key)' }, { value: 'lsbsteg', label: 'Sequential B,G,R plane fill with length' },
    { value: 'stegolsb', label: 'n LSBs with little-endian size tag' }], 'openstego-lsb'),
  stegpxGenerator: sel('Pixel generator', 'Pixel order for the "N:" format', T.STEGANO_GENERATORS, 'identity'),
  stegpxGeneratorArg: { type: 'string', label: 'Generator argument', description: 'm for ackermann (default 3) or LFSR size (default pixel count)', default: '' },
  stegpxNumLsb: { type: 'string', label: 'LSB count', description: 'For the size-tag format: 1-8 or auto', default: 'auto' },
  stegpxWordlist: { type: 'text', label: 'Password list', description: 'One candidate per line (the empty password is always tried)', default: '' },
  stegpxMaxDim: { type: 'number', label: 'Max dimension', description: 'Upper bound for width/height search', default: 8192 },
  stegpxPngPart: sel('Show', 'Report or extract a data region', [{ value: 'report', label: 'Report' }, { value: 'idat-tail', label: 'Bytes after the zlib stream' }, { value: 'extra-inflated', label: 'Inflated bytes beyond the image' }, { value: 'after-iend', label: 'Data after IEND' }], 'report'),
  stegpxAlphaMode: sel('Show', 'Report, image with alpha removed, or data streams', ['report', 'image', 'rgb-stream', 'lsb-stream'], 'report'),
  stegpxLowMode: sel('Show', 'Report, low-byte image or streams', ['report', 'image', 'stream', 'lsb-stream'], 'report'),
  stegpxFrame: { type: 'string', label: 'Frame', description: 'report, a frame number to render, or extN for an extension payload (GIF)', default: 'report' },
  stegpxRemap: sel('Palette view', 'Report, or render with a modified palette', ['report', 'random', 'isolate', 'parity'], 'report'),
  stegpxRemapArg: { type: 'number', label: 'Seed / index', description: 'Random seed, or the index to isolate', default: 1 },
  stegpxPaletteOrder: sel('Palette order', 'Order whose position LSB is read', ['luminance', 'rgb', 'index'], 'luminance'),
  stegpxScan: sel('Scan', 'Pixel order', ['xy', 'yx'], 'xy'),
  stegpxCompressed: { type: 'boolean', label: 'Huffman compressed', description: 'Data was compressed with the built-in English Huffman table', default: false },
  stegpxV1: { type: 'boolean', label: 'Version 1 ordering', description: 'Plain RGB sort even with a password (old versions)', default: false },
  stegpxBmpPart: sel('Show', 'Report or extract a hidden area', ['report', 'gap', 'trailing', 'padding', 'unused-bits', 'palette-reserved', 'fourth-byte'], 'report'),
  stegpxGapIndex: { type: 'string', label: 'Region', description: 'report or the number of an unreferenced region to extract', default: 'report' },
  stegpxPvdTable: { type: 'string', label: 'Range table', description: 'wu-tsai-6, wu-tsai-13, narrow-3bit or power-of-two widths summing to 256', default: 'wu-tsai-6' },
  stegpxPvdChannel: sel('Channel', 'Pixel values used for differences', ['gray', 'r', 'g', 'b', 'rgb'], 'gray'),
  stegpxPvdTraversal: sel('Traversal', 'Pair order', ['raster', 'zigzag', 'column'], 'raster'),
  stegpxBitOrder: sel('Byte assembly', 'First bit becomes MSB or LSB of each byte', [{ value: 'msb', label: 'MSB first' }, { value: 'lsb', label: 'LSB first' }], 'msb'),
  stegpxPietInput: { type: 'string', label: 'Program input', description: 'Text read by in(char) / in(number)', default: '' },
  stegpxMaxSteps: { type: 'number', label: 'Step limit', description: 'Stop after this many steps', default: 100000 },
  stegpxTrace: { type: 'boolean', label: 'Trace', description: 'Append a step-by-step trace', default: false },
  stegpxUnknown: sel('Unknown colours', 'How non-Piet colours are treated', ['white', 'black'], 'white'),
  stegpxCodelSize: { type: 'number', label: 'Codel size', description: '0 = estimate from colour runs', default: 0 },
  stegpxArithmetic: sel('Division/mod', 'spec: mod takes the divisor sign; c: truncation like the C reference interpreter', ['spec', 'c'], 'spec'),
  stegpxThreshold: { type: 'number', label: 'Threshold', description: 'Fusion threshold (calibrated 0.345; the originally documented 0.2 flags about 11-27% of clean images)', default: 0.345 },
  stegpxMapMode: sel('Map', 'Per-block LSB mean or n-bit LSB sum', [{ value: 'block', label: 'Block LSB mean' }, { value: 'sum', label: 'LSB sum' }], 'block'),
  stegpxBlock: { type: 'number', label: 'Block size', description: 'Pixels per block side', default: 8 },
  stegpxMapBits: { type: 'number', label: 'Bits', description: 'Low bits summed (LSB sum map)', default: 1 },
  stegpxMaxAlphabet: { type: 'number', label: 'Max alphabet', description: 'Largest number of distinct symbols treated as digits (2-6)', default: 6 },
  stegpxSnowCompressed: sel('Compression', 'Huffman decompression', ['auto', 'yes', 'no'], 'auto'),
  stegpxBaconCarrier: sel('Carrier', 'Letter attribute carrying A/B', ['all', 'case', 'markdown', 'html', 'unicode-styles', 'ab'], 'all'),
  stegpxMaxN: { type: 'number', label: 'Max letter position', description: 'Try letter positions up to N in each unit', default: 4 },
  stegpxHomoglyphMode: sel('Lookalike set / positions', 'auto tries every set; eligible = only letters that have a lookalike in the set, all = every Latin letter', ['auto', 'eligible:all', 'all:all', 'eligible:cyrillic-common', 'all:cyrillic-common', 'eligible:greek', 'all:greek'], 'auto'),
};

export { specTitle, latin1, utf8Strict, hexdump, toRGBA, decodePng };
