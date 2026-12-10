/**
 * JPEG marker walker and Huffman coefficient decoder (pure JS, browser + Node).
 *
 * walkJpeg(bytes, { decode }) walks every marker segment in file order, records
 * offsets/sizes, gaps and trailing data, and (with decode=true) entropy-decodes
 * every scan (baseline, extended 8/12-bit and progressive Huffman, restart
 * intervals, any sampling factors) into quantised DCT coefficients.
 *
 * Coefficient layout per component: Int16Array of
 *   paddedBlocksH * paddedBlocksW * 64, NATURAL (row-major) order inside a block,
 * blocks row-major. blocksW/blocksH are the real block counts
 * (ceil(ceil(X*h/hmax)/8)), paddedBlocksW/H cover whole MCUs (libjpeg keeps the
 * same dummy blocks for interleaved scans). Arithmetic-coded, lossless and
 * hierarchical frames are reported as unsupported (structure is still walked).
 *
 * Nothing throws: problems end up in `warnings` and partial results are kept.
 */

export const ZIGZAG = Int32Array.from([
  0, 1, 8, 16, 9, 2, 3, 10, 17, 24, 32, 25, 18, 11, 4, 5,
  12, 19, 26, 33, 40, 48, 41, 34, 27, 20, 13, 6, 7, 14, 21, 28,
  35, 42, 49, 56, 57, 50, 43, 36, 29, 22, 15, 23, 30, 37, 44, 51,
  58, 59, 52, 45, 38, 31, 39, 46, 53, 60, 61, 54, 47, 55, 62, 63,
]); // ZIGZAG[k] = natural index of zig-zag position k

export const UNZIGZAG = (() => {
  const t = new Int32Array(64);
  for (let k = 0; k < 64; k++) t[ZIGZAG[k]] = k;
  return t;
})(); // UNZIGZAG[natural] = zig-zag position

export const MARKER_NAMES = {
  0xC0: 'SOF0', 0xC1: 'SOF1', 0xC2: 'SOF2', 0xC3: 'SOF3', 0xC4: 'DHT', 0xC5: 'SOF5', 0xC6: 'SOF6', 0xC7: 'SOF7',
  0xC8: 'JPG', 0xC9: 'SOF9', 0xCA: 'SOF10', 0xCB: 'SOF11', 0xCC: 'DAC', 0xCD: 'SOF13', 0xCE: 'SOF14', 0xCF: 'SOF15',
  0xD8: 'SOI', 0xD9: 'EOI', 0xDA: 'SOS', 0xDB: 'DQT', 0xDC: 'DNL', 0xDD: 'DRI', 0xDE: 'DHP', 0xDF: 'EXP',
  0xFE: 'COM', 0x01: 'TEM',
};
for (let i = 0; i < 8; i++) MARKER_NAMES[0xD0 + i] = 'RST' + i;
for (let i = 0; i < 16; i++) MARKER_NAMES[0xE0 + i] = 'APP' + i;
for (let i = 0; i < 14; i++) MARKER_NAMES[0xF0 + i] = 'JPG' + i;

export const FRAME_TYPES = {
  0xC0: 'Baseline DCT, Huffman', 0xC1: 'Extended sequential DCT, Huffman', 0xC2: 'Progressive DCT, Huffman',
  0xC3: 'Lossless, Huffman', 0xC5: 'Differential sequential DCT, Huffman', 0xC6: 'Differential progressive DCT, Huffman',
  0xC7: 'Differential lossless, Huffman', 0xC9: 'Extended sequential DCT, arithmetic', 0xCA: 'Progressive DCT, arithmetic',
  0xCB: 'Lossless, arithmetic', 0xCD: 'Differential sequential DCT, arithmetic', 0xCE: 'Differential progressive DCT, arithmetic',
  0xCF: 'Differential lossless, arithmetic',
};

export function markerName(m) {
  return MARKER_NAMES[m] || ('0x' + m.toString(16).toUpperCase().padStart(2, '0'));
}

// ---------------------------------------------------------------------------
// Huffman tables
// ---------------------------------------------------------------------------
const LOOKAHEAD = 9;

/** Build decoding structures from the 16 BITS counts and HUFFVAL list (Annex C / F.2.2.3). */
export function buildHuffman(counts, symbols) {
  const look = new Int32Array(1 << LOOKAHEAD).fill(-1); // (len << 8) | symbol
  const maxcode = new Int32Array(18).fill(-1);
  const valptr = new Int32Array(17);
  const mincode = new Int32Array(17);
  let code = 0, k = 0;
  let overSubscribed = false;
  for (let len = 1; len <= 16; len++) {
    valptr[len] = k;
    mincode[len] = code;
    const n = counts[len - 1];
    for (let i = 0; i < n; i++) {
      if (len <= LOOKAHEAD) {
        const shift = LOOKAHEAD - len;
        const base = code << shift;
        for (let f = 0; f < (1 << shift); f++) {
          if (base + f < look.length) look[base + f] = (len << 8) | symbols[k];
        }
      }
      code++; k++;
    }
    if (n) maxcode[len] = code - 1;
    if (code > (1 << len)) overSubscribed = true;
    code <<= 1;
  }
  maxcode[17] = 0x7fffffff;
  return { look, maxcode, valptr, mincode, symbols: Uint8Array.from(symbols), overSubscribed };
}

// ---------------------------------------------------------------------------
// Entropy-coded segment bit reader (handles 0xFF00 stuffing and markers)
// ---------------------------------------------------------------------------
class BitReader {
  constructor(bytes, pos) {
    this.b = bytes; this.pos = pos; this.acc = 0; this.bits = 0;
    this.marker = -1; this.markerPos = -1; this.padded = 0;
  }
  fill() {
    const b = this.b;
    while (this.bits <= 24) {
      let v = 0;
      if (this.marker < 0 && this.pos < b.length) {
        const c = b[this.pos];
        if (c === 0xFF) {
          // skip fill bytes 0xFF 0xFF ...
          let p = this.pos + 1;
          while (p < b.length && b[p] === 0xFF) p++;
          const n = p < b.length ? b[p] : -1;
          if (n === 0) { v = 0xFF; this.pos = p + 1; }
          else { this.marker = n; this.markerPos = this.pos; this.padded++; }
        } else { v = c; this.pos++; }
      } else {
        this.padded++;
      }
      this.acc = ((this.acc << 8) | v) >>> 0;
      this.bits += 8;
    }
  }
  bit() {
    if (this.bits < 1) this.fill();
    this.bits--;
    return (this.acc >>> this.bits) & 1;
  }
  get(n) {
    if (n === 0) return 0;
    if (this.bits < n) this.fill();
    this.bits -= n;
    return (this.acc >>> this.bits) & ((1 << n) - 1);
  }
  decode(t) {
    if (this.bits < 16) this.fill();
    const peek = (this.acc >>> (this.bits - LOOKAHEAD)) & ((1 << LOOKAHEAD) - 1);
    const e = t.look[peek];
    if (e >= 0) { this.bits -= e >> 8; return e & 0xFF; }
    // slow path for codes longer than LOOKAHEAD bits
    let len = LOOKAHEAD + 1;
    let code = (this.acc >>> (this.bits - len)) & ((1 << len) - 1);
    while (len <= 16 && code > t.maxcode[len]) {
      len++;
      code = (this.acc >>> (this.bits - len)) & ((1 << len) - 1);
    }
    if (len > 16) { this.bits -= 1; this.badCode = (this.badCode || 0) + 1; return 0; }
    this.bits -= len;
    const idx = t.valptr[len] + code - t.mincode[len];
    if (idx < 0 || idx >= t.symbols.length) { this.badCode = (this.badCode || 0) + 1; return 0; }
    return t.symbols[idx];
  }
  receiveExtend(s) {
    if (s === 0) return 0;
    if (s > 16) { this.badCode = (this.badCode || 0) + 1; return 0; }
    if (this.bits < s) this.fill();
    this.bits -= s;
    const v = (this.acc >>> this.bits) & ((1 << s) - 1);
    return v < (1 << (s - 1)) ? v - (1 << s) + 1 : v;
  }
  /** Drop buffered bits; return the byte position of the pending marker, or of the next unread byte. */
  align() {
    this.acc = 0; this.bits = 0; this.padded = 0;
    return this.marker >= 0 ? this.markerPos : this.pos;
  }
}

// ---------------------------------------------------------------------------
// Segment helpers
// ---------------------------------------------------------------------------
function u16(b, o) { return o + 1 < b.length ? (b[o] << 8) | b[o + 1] : 0; }

function parseDQT(b, start, end, tables, list, warnings, segOffset) {
  let p = start;
  while (p < end) {
    const pq = b[p] >> 4, tq = b[p] & 15;
    p++;
    const n = pq ? 128 : 64;
    if (p + n > end) { warnings.push(`DQT at 0x${segOffset.toString(16)}: table ${tq} truncated`); break; }
    const zz = new Int32Array(64), nat = new Int32Array(64);
    for (let k = 0; k < 64; k++) {
      const v = pq ? (b[p + 2 * k] << 8) | b[p + 2 * k + 1] : b[p + k];
      zz[k] = v; nat[ZIGZAG[k]] = v;
    }
    p += n;
    if (tq > 3) warnings.push(`DQT at 0x${segOffset.toString(16)}: invalid table id ${tq}`);
    const t = { id: tq, precision: pq ? 16 : 8, zigzag: Array.from(zz), natural: Array.from(nat), segmentOffset: segOffset };
    tables[tq & 3] = t;
    list.push(t);
  }
}

function parseDHT(b, start, end, dc, ac, list, warnings, segOffset) {
  let p = start;
  while (p < end) {
    if (p + 17 > end) { warnings.push(`DHT at 0x${segOffset.toString(16)}: truncated header`); break; }
    const tc = b[p] >> 4, th = b[p] & 15;
    const counts = [];
    let total = 0;
    for (let i = 0; i < 16; i++) { counts.push(b[p + 1 + i]); total += b[p + 1 + i]; }
    p += 17;
    if (p + total > end) { warnings.push(`DHT at 0x${segOffset.toString(16)}: symbol list truncated`); break; }
    const symbols = Array.from(b.subarray(p, p + total));
    p += total;
    const t = buildHuffman(counts, symbols);
    if (t.overSubscribed) warnings.push(`DHT at 0x${segOffset.toString(16)}: table class ${tc} id ${th} is over-subscribed`);
    if (th > 3) warnings.push(`DHT at 0x${segOffset.toString(16)}: invalid table id ${th}`);
    if (tc === 0) dc[th & 3] = t; else ac[th & 3] = t;
    list.push({ cls: tc === 0 ? 'DC' : 'AC', id: th, counts, symbols, segmentOffset: segOffset });
  }
}

function parseSOF(b, start, end, marker, segOffset, warnings) {
  if (end - start < 6) { warnings.push(`SOF at 0x${segOffset.toString(16)} too short`); return null; }
  const f = {
    marker, type: FRAME_TYPES[marker] || markerName(marker), offset: segOffset,
    precision: b[start], height: u16(b, start + 1), width: u16(b, start + 3), components: [],
    progressive: marker === 0xC2 || marker === 0xC6 || marker === 0xCA || marker === 0xCE,
    arithmetic: marker >= 0xC9, lossless: marker === 0xC3 || marker === 0xC7 || marker === 0xCB || marker === 0xCF,
    hierarchical: marker === 0xC5 || marker === 0xC6 || marker === 0xC7 || marker >= 0xCD,
  };
  const nf = b[start + 5];
  if (start + 6 + nf * 3 > end) warnings.push(`SOF at 0x${segOffset.toString(16)}: component list truncated`);
  for (let i = 0; i < nf && start + 6 + i * 3 + 2 < end; i++) {
    const o = start + 6 + i * 3;
    let h = b[o + 1] >> 4, v = b[o + 1] & 15;
    if (h < 1 || h > 4 || v < 1 || v > 4) {
      warnings.push(`SOF component ${b[o]}: invalid sampling factors ${h}x${v}, clamped`);
      h = Math.min(4, Math.max(1, h)); v = Math.min(4, Math.max(1, v));
    }
    f.components.push({ id: b[o], h, v, tq: b[o + 2] });
  }
  return f;
}

// ---------------------------------------------------------------------------
// Coefficient storage setup
// ---------------------------------------------------------------------------
const MAX_BLOCKS = 1 << 24; // 16M blocks (1 GiB of coefficients) - absurd-size guard only

function setupFrame(frame, warnings, fileBytes = Infinity) {
  let hmax = 1, vmax = 1;
  for (const c of frame.components) { hmax = Math.max(hmax, c.h); vmax = Math.max(vmax, c.v); }
  frame.hmax = hmax; frame.vmax = vmax;
  frame.mcusX = Math.ceil(frame.width / (8 * hmax));
  frame.mcusY = Math.ceil(frame.height / (8 * vmax));
  let total = 0;
  for (const c of frame.components) {
    c.compWidth = Math.ceil(frame.width * c.h / hmax);
    c.compHeight = Math.ceil(frame.height * c.v / vmax);
    c.blocksW = Math.ceil(c.compWidth / 8);
    c.blocksH = Math.ceil(c.compHeight / 8);
    c.paddedBlocksW = frame.mcusX * c.h;
    c.paddedBlocksH = frame.mcusY * c.v;
    total += c.paddedBlocksW * c.paddedBlocksH;
  }
  // every block carries at least one Huffman-coded DC bit, so a frame cannot
  // hold more blocks than the file has bits: reject lying headers before allocating
  if (total > fileBytes * 8 + 1024) {
    warnings.push(`Frame declares ${frame.width}x${frame.height} (${total} blocks) but the file has only ${fileBytes} bytes, which can encode at most ${fileBytes * 8} blocks; coefficients not decoded`);
    frame.lyingSize = true;
    return false;
  }
  if (total > MAX_BLOCKS) {
    warnings.push(`Frame needs ${total} blocks (${frame.width}x${frame.height}); above the ${MAX_BLOCKS}-block safety limit, coefficients not decoded`);
    return false;
  }
  for (const c of frame.components) {
    c.coeffs = new Int16Array(c.paddedBlocksW * c.paddedBlocksH * 64);
  }
  return true;
}

// ---------------------------------------------------------------------------
// Scan decoding
// ---------------------------------------------------------------------------
function decodeScan(b, dataStart, frame, scan, dcTables, acTables, restartInterval, warnings) {
  const comps = scan.comps;
  const progressive = frame.progressive;
  const { Ss, Se, Ah, Al } = scan;
  const br = new BitReader(b, dataStart);
  let eobrun = 0;
  const stats = { restarts: 0, resyncs: 0, mcus: 0 };

  for (const c of comps) {
    c.pred = 0;
    if (!progressive || Ss === 0) {
      if ((!progressive || Ah === 0) && !dcTables[c.td]) { warnings.push(`Scan at 0x${scan.offset.toString(16)}: DC table ${c.td} not defined`); return { end: dataStart, stats }; }
    }
    if ((!progressive && !acTables[c.ta]) || (progressive && Ss > 0 && !acTables[c.ta])) {
      warnings.push(`Scan at 0x${scan.offset.toString(16)}: AC table ${c.ta} not defined`); return { end: dataStart, stats };
    }
  }

  // block decoders --------------------------------------------------------
  const decodeBaseline = (c, off) => {
    const co = c.comp.coeffs;
    const t = br.decode(dcTables[c.td]);
    const diff = t === 0 ? 0 : br.receiveExtend(t);
    c.pred += diff;
    co[off] = c.pred;
    const act = acTables[c.ta];
    for (let k = 1; k < 64;) {
      const rs = br.decode(act);
      const s = rs & 15, r = rs >> 4;
      if (s === 0) {
        if (r < 15) break;
        k += 16; continue;
      }
      k += r;
      if (k > 63) { br.badCode = (br.badCode || 0) + 1; break; }
      co[off + ZIGZAG[k]] = br.receiveExtend(s);
      k++;
    }
  };
  const decodeDCFirst = (c, off) => {
    const t = br.decode(dcTables[c.td]);
    const diff = t === 0 ? 0 : br.receiveExtend(t);
    c.pred += diff;
    c.comp.coeffs[off] = c.pred * (1 << Al);
  };
  const decodeDCRefine = (c, off) => {
    if (br.bit()) c.comp.coeffs[off] |= (1 << Al);
  };
  const decodeACFirst = (c, off) => {
    if (eobrun > 0) { eobrun--; return; }
    const co = c.comp.coeffs;
    const act = acTables[c.ta];
    for (let k = Ss; k <= Se;) {
      const rs = br.decode(act);
      const s = rs & 15, r = rs >> 4;
      if (s === 0) {
        if (r < 15) { eobrun = (1 << r) - 1; if (r) eobrun += br.get(r); break; }
        k += 16; continue;
      }
      k += r;
      if (k > 63) { br.badCode = (br.badCode || 0) + 1; break; }
      co[off + ZIGZAG[k]] = br.receiveExtend(s) * (1 << Al);
      k++;
    }
  };
  const decodeACRefine = (c, off) => {
    const co = c.comp.coeffs;
    const p1 = 1 << Al, m1 = -1 << Al;
    let k = Ss;
    if (eobrun <= 0) {
      const act = acTables[c.ta];
      for (; k <= Se;) {
        const rs = br.decode(act);
        let s = rs & 15, r = rs >> 4;
        let val = 0;
        if (s) {
          if (s !== 1) br.badCode = (br.badCode || 0) + 1;
          val = br.bit() ? p1 : m1;
        } else if (r !== 15) {
          eobrun = 1 << r;
          if (r) eobrun += br.get(r);
          break;
        }
        while (k <= Se) {
          const z = off + ZIGZAG[k];
          if (co[z] !== 0) {
            if (br.bit()) {
              if ((co[z] & p1) === 0) co[z] += co[z] >= 0 ? p1 : m1;
            }
          } else {
            if (r === 0) {
              if (val) co[z] = val;
              k++;
              break;
            }
            r--;
          }
          k++;
        }
      }
    }
    if (eobrun > 0) {
      for (; k <= Se; k++) {
        const z = off + ZIGZAG[k];
        if (co[z] !== 0) {
          if (br.bit()) {
            if ((co[z] & p1) === 0) co[z] += co[z] >= 0 ? p1 : m1;
          }
        }
      }
      eobrun--;
    }
  };

  let fn;
  if (!progressive) fn = decodeBaseline;
  else if (Ss === 0) fn = Ah === 0 ? decodeDCFirst : decodeDCRefine;
  else fn = Ah === 0 ? decodeACFirst : decodeACRefine;

  const single = comps.length === 1;
  let unitsTotal, unitsW;
  if (single) {
    const comp = comps[0].comp;
    unitsW = comp.blocksW;
    unitsTotal = comp.blocksW * comp.blocksH;
  } else {
    unitsW = frame.mcusX;
    unitsTotal = frame.mcusX * frame.mcusY;
  }

  const handleRestart = () => {
    const hadMarker = br.marker;
    const q = br.align();
    br.marker = -1; br.markerPos = -1;
    if (hadMarker >= 0xD0 && hadMarker <= 0xD7) {
      let r = q; while (r < b.length && b[r] === 0xFF) r++;
      br.pos = r + 1; stats.restarts++;
    } else {
      // not at a marker yet (or at a non-RST marker): search forward for the next RSTn
      let s = q;
      while (s + 1 < b.length && !(b[s] === 0xFF && b[s + 1] >= 0xD0 && b[s + 1] <= 0xD7)) {
        if (b[s] === 0xFF && b[s + 1] !== 0 && b[s + 1] !== 0xFF) break;
        s++;
      }
      if (s + 1 < b.length && b[s] === 0xFF && b[s + 1] >= 0xD0 && b[s + 1] <= 0xD7) {
        if (s - q > 0 || hadMarker >= 0) stats.resyncs++; else stats.restarts++;
        br.pos = s + 2;
      } else { br.pos = s; stats.resyncs++; }
    }
    for (const c of comps) c.pred = 0;
    eobrun = 0;
  };

  for (let u = 0; u < unitsTotal; u++) {
    if (restartInterval && u > 0 && u % restartInterval === 0) handleRestart();
    if (single) {
      const c = comps[0];
      const row = (u / unitsW) | 0, col = u % unitsW;
      fn(c, (row * c.comp.paddedBlocksW + col) * 64);
    } else {
      const my = (u / unitsW) | 0, mx = u % unitsW;
      for (const c of comps) {
        const comp = c.comp;
        for (let y = 0; y < comp.v; y++) {
          const row = my * comp.v + y;
          for (let x = 0; x < comp.h; x++) {
            const col = mx * comp.h + x;
            fn(c, (row * comp.paddedBlocksW + col) * 64);
          }
        }
      }
    }
    stats.mcus++;
  }
  const end = br.align();
  if (br.badCode) warnings.push(`Scan at 0x${scan.offset.toString(16)}: ${br.badCode} invalid Huffman codes / coefficient positions (corrupt data)`);
  stats.badCodes = br.badCode || 0;
  stats.prematureEnd = br.padded > 4;
  return { end, stats };
}

/** Find where an entropy-coded segment ends: first 0xFF followed by a byte other than 00, FF or RSTn. */
function findScanEnd(b, p) {
  let rst = 0;
  while (p + 1 < b.length) {
    if (b[p] === 0xFF) {
      const n = b[p + 1];
      if (n === 0x00) { p += 2; continue; }
      if (n === 0xFF) { p++; continue; }
      if (n >= 0xD0 && n <= 0xD7) { rst++; p += 2; continue; }
      return { end: p, rst };
    }
    p++;
  }
  return { end: b.length, rst, truncated: true };
}

// ---------------------------------------------------------------------------
// Main walker
// ---------------------------------------------------------------------------
/**
 * @param {Uint8Array} b
 * @param {{decode?: boolean, stopAtEOI?: boolean}} opts
 */
export function walkJpeg(b, opts = {}) {
  const decode = opts.decode !== false;
  const warnings = [];
  const res = {
    ok: false, size: b.length, segments: [], frame: null, frames: [], qtables: [], qtByScan: [], htables: [],
    scans: [], restartInterval: 0, restartIntervals: [], comments: [], app: [], gaps: [],
    eoiOffset: -1, trailing: null, warnings, decoded: false, unsupported: null, firstSOI: -1,
  };
  if (!(b instanceof Uint8Array)) { warnings.push('Input is not a byte array'); return res; }
  if (b.length < 4 || b[0] !== 0xFF || b[1] !== 0xD8) {
    // allow leading junk: look for SOI within the first 64 KiB
    let s = -1;
    for (let i = 0; i + 2 < Math.min(b.length, 65536); i++) if (b[i] === 0xFF && b[i + 1] === 0xD8 && b[i + 2] === 0xFF) { s = i; break; }
    if (s < 0) { warnings.push('No JPEG SOI marker (FF D8) found at the start of the data'); return res; }
    warnings.push(`SOI found at offset 0x${s.toString(16)}, ${s} bytes of leading data before it`);
    res.gaps.push({ offset: 0, length: s, where: 'before SOI' });
    res.firstSOI = s;
  } else res.firstSOI = 0;

  const qt = [null, null, null, null];
  const dcT = [null, null, null, null], acT = [null, null, null, null];
  let restartInterval = 0;
  let frame = null;
  let coeffsReady = false;
  res.segments.push({ offset: res.firstSOI, marker: 0xD8, name: 'SOI', length: 2, dataOffset: res.firstSOI + 2, dataLength: 0 });
  let p = res.firstSOI + 2;
  let guard = 0;

  while (p < b.length) {
    if (++guard > 1e6) { warnings.push('Too many segments; stopping marker walk'); break; }
    if (b[p] !== 0xFF) {
      // garbage between segments: scan to next 0xFF that starts a plausible marker
      let q = p;
      while (q + 1 < b.length && !(b[q] === 0xFF && b[q + 1] !== 0 && b[q + 1] !== 0xFF)) q++;
      if (q + 1 >= b.length) q = b.length;
      res.gaps.push({ offset: p, length: q - p, where: 'between segments' });
      warnings.push(`${q - p} unexpected bytes between segments at 0x${p.toString(16)}`);
      p = q;
      continue;
    }
    // fill bytes
    let q = p;
    while (q + 1 < b.length && b[q + 1] === 0xFF) q++;
    if (q + 1 >= b.length) { res.gaps.push({ offset: p, length: b.length - p, where: 'truncated marker' }); break; }
    if (q > p) res.segments.push({ offset: p, marker: 0xFF, name: 'fill', length: q - p, dataOffset: p, dataLength: q - p });
    const m = b[q + 1];
    const mOff = q;
    p = q + 2;
    if (m === 0xD8) { res.segments.push({ offset: mOff, marker: m, name: 'SOI', length: 2, dataOffset: p, dataLength: 0 }); warnings.push(`Second SOI at 0x${mOff.toString(16)}`); continue; }
    if (m === 0xD9) {
      res.segments.push({ offset: mOff, marker: m, name: 'EOI', length: 2, dataOffset: p, dataLength: 0 });
      res.eoiOffset = mOff;
      break;
    }
    if ((m >= 0xD0 && m <= 0xD7) || m === 0x01) {
      res.segments.push({ offset: mOff, marker: m, name: markerName(m), length: 2, dataOffset: p, dataLength: 0 });
      warnings.push(`Stray ${markerName(m)} marker at 0x${mOff.toString(16)} outside entropy-coded data`);
      continue;
    }
    if (p + 2 > b.length) { warnings.push(`Truncated segment header at 0x${mOff.toString(16)}`); break; }
    const len = u16(b, p);
    if (len < 2) { warnings.push(`Invalid segment length ${len} at 0x${mOff.toString(16)}`); break; }
    const segEnd = p + len;
    const truncated = segEnd > b.length;
    if (truncated) warnings.push(`${markerName(m)} at 0x${mOff.toString(16)} declares ${len} bytes but only ${b.length - p} remain`);
    const dStart = p + 2, dEnd = Math.min(segEnd, b.length);
    const seg = { offset: mOff, marker: m, name: markerName(m), length: len + 2, dataOffset: dStart, dataLength: dEnd - dStart };
    res.segments.push(seg);

    if (m === 0xDB) parseDQT(b, dStart, dEnd, qt, res.qtables, warnings, mOff);
    else if (m === 0xC4) parseDHT(b, dStart, dEnd, dcT, acT, res.htables, warnings, mOff);
    else if (m === 0xDD) { restartInterval = u16(b, dStart); res.restartIntervals.push({ offset: mOff, interval: restartInterval }); res.restartInterval = restartInterval; }
    else if (m === 0xFE) res.comments.push({ offset: mOff, length: dEnd - dStart, bytes: b.subarray(dStart, dEnd) });
    else if (m >= 0xE0 && m <= 0xEF) res.app.push({ offset: mOff, n: m - 0xE0, dataOffset: dStart, length: dEnd - dStart, bytes: b.subarray(dStart, dEnd) });
    else if (m === 0xDC) { seg.dnl = u16(b, dStart); if (frame && frame.height === 0) { frame.height = seg.dnl; warnings.push('Height defined by DNL marker; coefficients of the first scan were not decoded'); } }
    else if (m >= 0xC0 && m <= 0xCF && m !== 0xC4 && m !== 0xC8 && m !== 0xCC) {
      const f = parseSOF(b, dStart, dEnd, m, mOff, warnings);
      if (f) {
        res.frames.push(f);
        if (frame) warnings.push(`Additional frame header ${markerName(m)} at 0x${mOff.toString(16)} (hierarchical or concatenated image)`);
        else {
          frame = f; res.frame = f;
          if (f.arithmetic) res.unsupported = 'arithmetic-coded JPEG (coefficients not decoded)';
          else if (f.lossless) res.unsupported = 'lossless JPEG (no DCT coefficients)';
          else if (f.hierarchical) res.unsupported = 'hierarchical (differential) JPEG';
          else if (f.height === 0) res.unsupported = 'image height defined by DNL marker';
          else if (f.components.length === 0) res.unsupported = 'frame without components';
          else if (decode) { coeffsReady = setupFrame(f, warnings, b.length); if (f.lyingSize) res.unsupported = 'frame size larger than the file can encode (corrupt or crafted header)'; }
        }
      }
    }

    if (m === 0xDA) {
      // SOS: parse header then the entropy-coded data
      const ns = b[dStart];
      const scan = { offset: mOff, headerLength: len + 2, components: [], comps: [], Ss: 0, Se: 63, Ah: 0, Al: 0 };
      for (let i = 0; i < ns && dStart + 1 + i * 2 + 1 < dEnd; i++) {
        const cs = b[dStart + 1 + i * 2], t = b[dStart + 2 + i * 2];
        scan.components.push({ id: cs, td: t >> 4, ta: t & 15 });
      }
      const o = dStart + 1 + ns * 2;
      if (o + 2 < dEnd + 1) { scan.Ss = b[o]; scan.Se = b[o + 1]; scan.Ah = b[o + 2] >> 4; scan.Al = b[o + 2] & 15; }
      scan.dataOffset = Math.min(segEnd, b.length);
      const fe = findScanEnd(b, scan.dataOffset);
      scan.restartMarkers = fe.rst;
      scan.restartInterval = restartInterval;
      scan.qtables = qt.map((t) => (t ? t.id : null));
      res.qtByScan.push(qt.map((t) => t));
      if (frame && coeffsReady && !res.unsupported) {
        let okScan = true;
        for (const sc of scan.components) {
          const comp = frame.components.find((c) => c.id === sc.id);
          if (!comp) { warnings.push(`Scan at 0x${mOff.toString(16)} references unknown component ${sc.id}`); okScan = false; break; }
          scan.comps.push({ comp, td: sc.td & 3, ta: sc.ta & 3, pred: 0 });
        }
        if (frame.progressive) {
          if (scan.Ss > 63 || scan.Se > 63 || scan.Ss > scan.Se || (scan.Ss === 0 && scan.Se !== 0) || (scan.Ss > 0 && scan.comps.length !== 1)) {
            warnings.push(`Progressive scan at 0x${mOff.toString(16)} has invalid parameters Ss=${scan.Ss} Se=${scan.Se}`);
            okScan = false;
          }
        }
        if (okScan && scan.comps.length) {
          const r = decodeScan(b, scan.dataOffset, frame, scan, dcT, acT, restartInterval, warnings);
          scan.decodeStats = r.stats;
          scan.decodedEnd = r.end;
          res.decoded = true;
        }
      }
      delete scan.comps;
      scan.dataLength = fe.end - scan.dataOffset;
      if (fe.truncated) warnings.push(`Entropy-coded data of scan at 0x${mOff.toString(16)} runs to end of file (no EOI)`);
      res.scans.push(scan);
      p = fe.end;
      continue;
    }
    p = segEnd;
  }

  if (res.eoiOffset >= 0) {
    const after = res.eoiOffset + 2;
    if (after < b.length) res.trailing = { offset: after, length: b.length - after };
  } else warnings.push('No EOI marker found');
  if (!frame) warnings.push('No frame header (SOFn) found');
  res.ok = !!frame;
  if (frame && frame.components) {
    res.components = frame.components.map((c) => ({
      id: c.id, h: c.h, v: c.v, tq: c.tq,
      blocksW: c.blocksW, blocksH: c.blocksH, paddedBlocksW: c.paddedBlocksW, paddedBlocksH: c.paddedBlocksH,
      coeffs: c.coeffs || null,
    }));
  }
  return res;
}

/** Compact the padded coefficient array to only the real blocksW x blocksH area. */
export function realBlocks(comp) {
  if (!comp.coeffs) return new Int16Array(0);
  if (comp.paddedBlocksW === comp.blocksW && comp.paddedBlocksH === comp.blocksH) return comp.coeffs;
  const out = new Int16Array(comp.blocksW * comp.blocksH * 64);
  for (let r = 0; r < comp.blocksH; r++) {
    out.set(comp.coeffs.subarray(r * comp.paddedBlocksW * 64, (r * comp.paddedBlocksW + comp.blocksW) * 64), r * comp.blocksW * 64);
  }
  return out;
}

/**
 * Decode coefficients. Returns { ok, error?, width, height, precision, progressive,
 * components:[{id,h,v,tq,blocksW,blocksH,paddedBlocksW,paddedBlocksH,coeffs,quant}], walk }.
 * `quant` is the natural-order table that was active for the component at the last scan.
 */
export function decodeJpegCoefficients(bytes) {
  const w = walkJpeg(bytes, { decode: true });
  if (!w.frame) return { ok: false, error: w.warnings[0] || 'not a JPEG', walk: w };
  if (w.unsupported) return { ok: false, error: 'Unsupported: ' + w.unsupported, walk: w };
  if (!w.decoded) return { ok: false, error: 'No scan could be decoded', walk: w };
  const lastQt = w.qtByScan.length ? w.qtByScan[w.qtByScan.length - 1] : [];
  const comps = w.components.map((c) => ({ ...c, quant: lastQt[c.tq & 3] ? lastQt[c.tq & 3].natural : null }));
  return {
    ok: true, width: w.frame.width, height: w.frame.height, precision: w.frame.precision,
    progressive: w.frame.progressive, hmax: w.frame.hmax, vmax: w.frame.vmax,
    components: comps, walk: w,
  };
}
