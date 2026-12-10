/**
 * Baseline Huffman JPEG writer for quantised coefficient arrays (pure, worker friendly).
 *
 * Input: the shape returned by decodeJpegCoefficients (width, height, components with id, h, v, tq,
 * blocksW/H, paddedBlocksW/H, natural-order Int16 coefficients and natural-order quant tables), so a
 * baseline or progressive JPEG can be parsed, its coefficients changed and written back without any
 * pixel-domain recompression. Output: SOI, the original APPn / COM segments (EXIF, ICC, Adobe ...),
 * DQT (same tables), SOF0 (SOF1 when a table needs 16-bit entries), optimal Huffman tables (Annex K.2,
 * 16-bit length limit; one DC + AC pair for the first component, one for the others), one interleaved
 * scan (non-interleaved for a single component), EOI. No restart markers.
 *
 * Also: encodeJpegRgba (forward DCT + IJG-scaled standard tables, 4:4:4 or 4:2:0) - the tool's own
 * JPEG encoder, used to produce JPEG output and as one of the recompression paths in tests.
 */
import { ZIGZAG } from './jpegDecode.js';
import { forwardDct } from './dctMath.js';

// ---------------------------------------------------------------------------------------------
// bit writer with 0xFF byte stuffing
// ---------------------------------------------------------------------------------------------
class BitWriter {
  constructor(cap = 1 << 16) { this.buf = new Uint8Array(cap); this.n = 0; this.acc = 0; this.bits = 0; }
  byte(b) { if (this.n + 2 > this.buf.length) { const nb = new Uint8Array(this.buf.length * 2); nb.set(this.buf); this.buf = nb; } this.buf[this.n++] = b; if (b === 0xff) this.buf[this.n++] = 0; }
  put(code, len) {
    // len <= 16 (+ up to 15 extra bits are written by a second call)
    this.acc = (this.acc << len) | (code & ((1 << len) - 1)); this.bits += len;
    while (this.bits >= 8) { this.bits -= 8; this.byte((this.acc >>> this.bits) & 0xff); }
    this.acc &= (1 << this.bits) - 1;
  }
  flush() { if (this.bits > 0) this.put((1 << (8 - this.bits)) - 1, 8 - this.bits); return this.buf.subarray(0, this.n); }
}

const category = (v) => { let a = v < 0 ? -v : v, n = 0; while (a) { n++; a >>= 1; } return n; };
const extraBits = (v, s) => (v < 0 ? v + (1 << s) - 1 : v);

// ---------------------------------------------------------------------------------------------
// optimal Huffman table (JPEG Annex K.2) from symbol frequencies
// ---------------------------------------------------------------------------------------------
export function huffmanFromFreq(freqIn) {
  const freq = new Float64Array(257); for (let i = 0; i < 256; i++) freq[i] = freqIn[i] || 0; freq[256] = 1; // reserved all-ones code
  const codesize = new Int32Array(257), others = new Int32Array(257).fill(-1);
  for (;;) {
    let c1 = -1, c2 = -1, v = Infinity;
    for (let i = 0; i <= 256; i++) if (freq[i] > 0 && freq[i] <= v) { v = freq[i]; c1 = i; }
    v = Infinity;
    for (let i = 0; i <= 256; i++) if (freq[i] > 0 && freq[i] <= v && i !== c1) { v = freq[i]; c2 = i; }
    if (c2 < 0) break;
    freq[c1] += freq[c2]; freq[c2] = 0;
    codesize[c1]++; while (others[c1] >= 0) { c1 = others[c1]; codesize[c1]++; }
    others[c1] = c2;
    codesize[c2]++; while (others[c2] >= 0) { c2 = others[c2]; codesize[c2]++; }
  }
  const bits = new Int32Array(33);
  for (let i = 0; i <= 256; i++) if (codesize[i]) bits[codesize[i]]++;
  for (let i = 32; i > 16; i--) {
    while (bits[i] > 0) {
      let j = i - 2; while (bits[j] === 0) j--;
      bits[i] -= 2; bits[i - 1]++; bits[j + 1] += 2; bits[j]--;
    }
  }
  let i = 16; while (bits[i] === 0) i--; bits[i]--; // remove the reserved code
  const symbols = [];
  for (let len = 1; len <= 32; len++) for (let s = 0; s < 256; s++) if (codesize[s] === len) symbols.push(s);
  const counts = Array.from(bits.subarray(1, 17));
  // canonical codes
  const code = new Int32Array(256), size = new Int32Array(256);
  let k = 0, c = 0;
  for (let len = 1; len <= 16; len++) { for (let j = 0; j < counts[len - 1]; j++) { code[symbols[k]] = c; size[symbols[k]] = len; k++; c++; } c <<= 1; }
  return { counts, symbols: symbols.slice(0, k), code, size };
}

function segment(marker, payload) { const o = new Uint8Array(4 + payload.length); o[0] = 0xff; o[1] = marker; o[2] = (payload.length + 2) >> 8; o[3] = (payload.length + 2) & 255; o.set(payload, 4); return o; }

/** Blocks in scan order: [{ ci, base }] (interleaved MCU order, or raster order for one component). */
function scanBlocks(dec, visit) {
  const comps = dec.components;
  if (comps.length === 1) {
    const c = comps[0];
    for (let by = 0; by < c.blocksH; by++) for (let bx = 0; bx < c.blocksW; bx++) visit(0, (by * c.paddedBlocksW + bx) * 64);
    return;
  }
  const hmax = Math.max(...comps.map((c) => c.h)), vmax = Math.max(...comps.map((c) => c.v));
  const mx = Math.ceil(dec.width / (8 * hmax)), my = Math.ceil(dec.height / (8 * vmax));
  for (let y = 0; y < my; y++) for (let x = 0; x < mx; x++) for (let ci = 0; ci < comps.length; ci++) {
    const c = comps[ci];
    for (let v = 0; v < c.v; v++) for (let u = 0; u < c.h; u++) visit(ci, ((y * c.v + v) * c.paddedBlocksW + x * c.h + u) * 64);
  }
}

/**
 * Write a baseline JPEG. dec: decodeJpegCoefficients output (or the same shape); opts.keep: original
 * file bytes whose APPn / COM segments are copied (default dec.walk source when available).
 */
export function writeBaselineJpeg(dec, opts = {}) {
  const comps = dec.components;
  if (!comps.length || comps.length > 4) throw new Error('JPEG writer: 1 to 4 components supported');
  const tableOf = (ci) => (ci === 0 ? 0 : 1);
  const nT = comps.length > 1 ? 2 : 1;
  // statistics pass
  const dcF = [new Float64Array(256), new Float64Array(256)], acF = [new Float64Array(256), new Float64Array(256)];
  const pred = new Int32Array(comps.length);
  scanBlocks(dec, (ci, base) => {
    const co = comps[ci].coeffs, t = tableOf(ci);
    const diff = co[base] - pred[ci]; pred[ci] = co[base];
    dcF[t][category(diff)]++;
    let run = 0;
    for (let k = 1; k < 64; k++) {
      const v = co[base + ZIGZAG[k]];
      if (v === 0) { run++; continue; }
      while (run > 15) { acF[t][0xf0]++; run -= 16; }
      const s = category(v); if (s > 10) throw new Error('JPEG writer: AC coefficient out of the 8-bit baseline range');
      acF[t][(run << 4) | s]++; run = 0;
    }
    if (run) acF[t][0]++;
  });
  const dcH = [], acH = [];
  for (let t = 0; t < nT; t++) { dcH.push(huffmanFromFreq(dcF[t])); acH.push(huffmanFromFreq(acF[t])); }
  // encode pass
  const bw = new BitWriter(Math.max(1 << 16, comps.reduce((a, c) => a + c.paddedBlocksW * c.paddedBlocksH, 0) * 16));
  pred.fill(0);
  scanBlocks(dec, (ci, base) => {
    const co = comps[ci].coeffs, t = tableOf(ci), D = dcH[t], A = acH[t];
    const diff = co[base] - pred[ci]; pred[ci] = co[base];
    const s = category(diff); bw.put(D.code[s], D.size[s]); if (s) bw.put(extraBits(diff, s), s);
    let run = 0;
    for (let k = 1; k < 64; k++) {
      const v = co[base + ZIGZAG[k]];
      if (v === 0) { run++; continue; }
      while (run > 15) { bw.put(A.code[0xf0], A.size[0xf0]); run -= 16; }
      const z = category(v), sym = (run << 4) | z; bw.put(A.code[sym], A.size[sym]); bw.put(extraBits(v, z), z); run = 0;
    }
    if (run) bw.put(A.code[0], A.size[0]);
  });
  const scan = bw.flush();
  // headers
  const parts = [new Uint8Array([0xff, 0xd8])];
  const keep = opts.keep || null;
  let hadApp = false;
  if (keep && dec.walk) {
    for (const sg of dec.walk.segments) if ((sg.marker >= 0xe0 && sg.marker <= 0xef) || sg.marker === 0xfe) { parts.push(keep.subarray(sg.offset, sg.offset + sg.length)); if (sg.marker >= 0xe0) hadApp = true; }
  }
  if (!hadApp && comps.length !== 4) parts.push(segment(0xe0, new Uint8Array([0x4a, 0x46, 0x49, 0x46, 0, 1, 1, 0, 0, 1, 0, 1, 0, 0])));
  const tq = [...new Set(comps.map((c) => c.tq & 3))];
  let wide = false;
  for (const id of tq) {
    const q = comps.find((c) => (c.tq & 3) === id).quant;
    const w16 = q.some((v) => v > 255); wide = wide || w16;
    const p = new Uint8Array(1 + (w16 ? 128 : 64)); p[0] = (w16 ? 0x10 : 0) | id;
    for (let k = 0; k < 64; k++) { const v = q[ZIGZAG[k]]; if (w16) { p[1 + 2 * k] = v >> 8; p[2 + 2 * k] = v & 255; } else p[1 + k] = v; }
    parts.push(segment(0xdb, p));
  }
  const sof = new Uint8Array(6 + 3 * comps.length);
  sof[0] = 8; sof[1] = dec.height >> 8; sof[2] = dec.height & 255; sof[3] = dec.width >> 8; sof[4] = dec.width & 255; sof[5] = comps.length;
  comps.forEach((c, i) => { sof[6 + 3 * i] = c.id; sof[7 + 3 * i] = (c.h << 4) | c.v; sof[8 + 3 * i] = c.tq & 3; });
  parts.push(segment(wide ? 0xc1 : 0xc0, sof));
  for (let t = 0; t < nT; t++) for (const [cls, H] of [[0, dcH[t]], [1, acH[t]]]) {
    const p = new Uint8Array(17 + H.symbols.length); p[0] = (cls << 4) | t; p.set(H.counts, 1); p.set(H.symbols, 17);
    parts.push(segment(0xc4, p));
  }
  const sos = new Uint8Array(4 + 2 * comps.length);
  sos[0] = comps.length; comps.forEach((c, i) => { sos[1 + 2 * i] = c.id; sos[2 + 2 * i] = (tableOf(i) << 4) | tableOf(i); });
  sos[1 + 2 * comps.length] = 0; sos[2 + 2 * comps.length] = 63; sos[3 + 2 * comps.length] = 0;
  parts.push(segment(0xda, sos), scan, new Uint8Array([0xff, 0xd9]));
  const out = new Uint8Array(parts.reduce((a, p) => a + p.length, 0)); let o = 0; for (const p of parts) { out.set(p, o); o += p.length; }
  return out;
}

// ---------------------------------------------------------------------------------------------
// the tool's own encoder: RGBA -> baseline JPEG (IJG quality scaling of the Annex K tables)
// ---------------------------------------------------------------------------------------------
const STD_LUMA = [16, 11, 10, 16, 24, 40, 51, 61, 12, 12, 14, 19, 26, 58, 60, 55, 14, 13, 16, 24, 40, 57, 69, 56, 14, 17, 22, 29, 51, 87, 80, 62, 18, 22, 37, 56, 68, 109, 103, 77, 24, 35, 55, 64, 81, 104, 113, 92, 49, 64, 78, 87, 103, 121, 120, 101, 72, 92, 95, 98, 112, 100, 103, 99];
const STD_CHROMA = [17, 18, 24, 47, 99, 99, 99, 99, 18, 21, 26, 66, 99, 99, 99, 99, 24, 26, 56, 99, 99, 99, 99, 99, 47, 66, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99];
/** IJG-scaled quantisation table (natural order) for quality 1..100. */
export function qualityTable(quality, chroma = false) {
  const q = Math.max(1, Math.min(100, Math.round(quality))), s = q < 50 ? 5000 / q : 200 - 2 * q;
  return Int32Array.from(chroma ? STD_CHROMA : STD_LUMA, (b) => Math.max(1, Math.min(255, Math.floor((b * s + 50) / 100))));
}

/** RGB -> YCbCr planes (JFIF, full range). grey: one plane. */
export function rgbaToYcc(rgba, w, h, grey) {
  const N = w * h, Y = new Float32Array(N);
  if (grey) { for (let i = 0; i < N; i++) Y[i] = rgba[i * 4]; return [Y]; }
  const Cb = new Float32Array(N), Cr = new Float32Array(N);
  for (let i = 0; i < N; i++) {
    const r = rgba[i * 4], g = rgba[i * 4 + 1], b = rgba[i * 4 + 2];
    Y[i] = 0.299 * r + 0.587 * g + 0.114 * b;
    Cb[i] = -0.168735892 * r - 0.331264108 * g + 0.5 * b + 128;
    Cr[i] = 0.5 * r - 0.418687589 * g - 0.081312411 * b + 128;
  }
  return [Y, Cb, Cr];
}

/**
 * Encode RGBA as a baseline JPEG. opts: { quality = 90, subsampling: '444' | '420', grey (auto when R=G=B) }
 */
export function encodeJpegRgba(rgba, w, h, opts = {}) {
  const quality = opts.quality ?? 90;
  let grey = opts.grey;
  if (grey == null) { grey = true; for (let i = 0; i < w * h && grey; i++) if (rgba[i * 4] !== rgba[i * 4 + 1] || rgba[i * 4] !== rgba[i * 4 + 2]) grey = false; }
  const planes = rgbaToYcc(rgba, w, h, grey);
  const sub = !grey && opts.subsampling === '420';
  const hmax = sub ? 2 : 1, vmax = sub ? 2 : 1;
  const mx = Math.ceil(w / (8 * hmax)), my = Math.ceil(h / (8 * vmax));
  const qt = [qualityTable(quality, false), qualityTable(quality, true)];
  const comps = planes.map((P, ci) => {
    const ch = ci === 0 ? hmax : 1, cv = ci === 0 ? vmax : 1;
    const cw = Math.ceil((w * ch) / hmax), chh = Math.ceil((h * cv) / vmax);
    const pbw = mx * ch, pbh = my * cv, coeffs = new Int16Array(pbw * pbh * 64);
    // component plane (box-filtered when subsampled), edge-replicated padding
    const fx = hmax / ch, fy = vmax / cv;
    const f = new Float64Array(64), F = new Float64Array(64), q = qt[ci === 0 ? 0 : 1];
    for (let by = 0; by < pbh; by++) for (let bx = 0; bx < pbw; bx++) {
      for (let y = 0; y < 8; y++) for (let x = 0; x < 8; x++) {
        const px = Math.min(cw - 1, bx * 8 + x), py = Math.min(chh - 1, by * 8 + y);
        let s = 0, n = 0;
        for (let dy = 0; dy < fy; dy++) for (let dx = 0; dx < fx; dx++) { const sx = Math.min(w - 1, px * fx + dx), sy = Math.min(h - 1, py * fy + dy); s += P[sy * w + sx]; n++; }
        f[y * 8 + x] = s / n - 128;
      }
      forwardDct(f, F);
      const base = (by * pbw + bx) * 64;
      for (let k = 0; k < 64; k++) coeffs[base + k] = Math.round(F[k] / q[k]);
    }
    return { id: ci + 1, h: ch, v: cv, tq: ci === 0 ? 0 : 1, blocksW: Math.ceil(cw / 8), blocksH: Math.ceil(chh / 8), paddedBlocksW: pbw, paddedBlocksH: pbh, coeffs, quant: q };
  });
  return writeBaselineJpeg({ width: w, height: h, components: comps });
}
