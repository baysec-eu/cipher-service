// Generic bit-field extraction engine for lossless images (PNG, BMP, GIF, TIFF, SIMG1)
// with the full option matrix of the classic Ruby LSB scanner, plus extensions:
// explicit bit lists, palette-index mode, step/offset, padding control, 16-bit samples.
//
// Spec notation (compatible with the classic scanner): "b1,rgb,lsb,xy" or "r3g2b3,msb,Yx,prime".
//   bits:     1..8 = lowest N bits (taken high to low), mask = 0x.. / binary string (taken high to low),
//             list = explicit indexes in extraction order, e.g. "7,0" or "15,8" for 16-bit samples
//   channels: any sequence of r g b a (repeats allowed), per-channel counts like r3g2b3, or i (palette index)
//   bit order "lsb": first extracted bit becomes the byte's most significant bit (classic naming);
//             "msb": first extracted bit becomes the byte's least significant bit
//   order:    xy yx XY YX Xy yX xY Yx (uppercase = that axis reversed); byte orders by bY yb Yb By BY yB YB
//             iterate the raw stored row bytes (BMP rows include their padding bytes)

import { colorPlanes } from './imageDecode.js';
import { scoreBytes, latin1, yieldTick, entropyOf, verifyContainer } from './common.js';

export const ALL_ORDERS = ['xy', 'yx', 'XY', 'YX', 'Xy', 'yX', 'xY', 'Yx'];
export const BMP_ALL_ORDERS = ['bY', 'xY', 'xy', 'yx', 'XY', 'YX', 'Xy', 'yX', 'Yx'];

/** Bit indexes per the classic scanner: count n -> [n-1..0]; mask -> set bits high to low. */
export function bitIndexes(bits) {
  if (Array.isArray(bits)) return bits.slice();
  if (typeof bits === 'object' && bits && bits.mask != null) {
    const r = [];
    for (let i = 15; i >= 0; i--) if ((bits.mask >> i) & 1) r.push(i);
    return r;
  }
  const n = +bits;
  if (n >= 1 && n <= 16) { const r = []; for (let i = n - 1; i >= 0; i--) r.push(i); return r; }
  throw new Error(`invalid bits value ${bits}`);
}

/** Parse a bits spec string: "1", "1-8" (range -> list of counts), "0x88", "00001110", "list:7,0". */
export function parseBitsSpec(s) {
  const t = String(s == null ? '1' : s).trim();
  if (/^list:/i.test(t)) return [t.slice(5).split(/[\s,]+/).filter(Boolean).map((x) => { const v = parseInt(x, 10); if (!(v >= 0 && v <= 15)) throw new Error(`bit index ${x} out of range 0..15`); return v; })];
  if (/^0x[0-9a-f]+$/i.test(t)) return [{ mask: parseInt(t, 16) & 0xffff }];
  if (/^[01]{8}$|^[01]{16}$/.test(t)) return [{ mask: parseInt(t, 2) }];
  const out = [];
  for (const part of t.split(',')) {
    const p = part.trim();
    if (!p) continue;
    const m = /^(\d+)\s*-\s*(\d+)$/.exec(p);
    if (m) { for (let i = +m[1]; i <= +m[2]; i++) out.push(i); continue; }
    if (/^0x[0-9a-f]+$/i.test(p)) { out.push({ mask: parseInt(p, 16) & 0xffff }); continue; }
    if (/^[01]{8}$|^[01]{16}$/.test(p)) { out.push({ mask: parseInt(p, 2) }); continue; }
    const v = parseInt(p, 10);
    if (!(v >= 1 && v <= 16)) throw new Error(`bits value "${p}" must be 1..16, a 0x mask, an 8/16-digit binary mask or list:...`);
    out.push(v);
  }
  if (!out.length) throw new Error('empty bits spec');
  return out;
}

function bitsTag(bits) {
  if (Array.isArray(bits)) return 'bl' + bits.join('.');
  if (typeof bits === 'object') {
    const m = bits.mask;
    if (/^0*1{1,8}$/.test(m.toString(2)) && m < 256) return 'b' + m.toString(2).replace(/^0+/, '').length;
    return 'b' + m.toString(2).padStart(8, '0');
  }
  return 'b' + bits;
}

/** Parse channels: "rgb" -> [['r',null],...]; "r3g2b3" -> per-channel counts; "i" -> palette index. */
export function parseChannels(s) {
  const t = String(s || 'rgb').trim().toLowerCase();
  if (/^([rgbai]\d{1,2})+$/.test(t)) {
    const out = [];
    for (const m of t.matchAll(/([rgbai])(\d{1,2})/g)) { const n = +m[2]; if (!(n >= 1 && n <= 16)) throw new Error(`channel bit count ${n} out of range`); out.push([m[1], n]); }
    return out;
  }
  if (/^[rgbai]+$/.test(t)) return t.split('').map((c) => [c, null]);
  throw new Error(`invalid channels "${s}" (use letters r g b a i, e.g. rgb, bgr, abgr, r3g2b3)`);
}

const sieveCache = new Map();
function isPrimeSieve(n) {
  if (sieveCache.has(n)) return sieveCache.get(n);
  const s = sieveRaw(n);
  if (sieveCache.size > 4) sieveCache.clear();
  sieveCache.set(n, s);
  return s;
}
function sieveRaw(n) {
  const s = new Uint8Array(n + 1);
  if (n >= 0) s[0] = 1; if (n >= 1) s[1] = 1;
  for (let i = 2; i * i <= n; i++) if (!s[i]) for (let j = i * i; j <= n; j += i) s[j] = 1;
  return s; // 0 = prime
}

/** Pixel visiting order as an index array (row-major pixel indexes). */
export function orderIndexes(width, height, order) {
  if (!/^(xy|yx)$/i.test(order)) throw new Error(`invalid pixel order "${order}" (use xy yx XY YX Xy yX xY Yx)`);
  const out = new Uint32Array(width * height);
  const xr = order.indexOf('X') >= 0, yr = order.indexOf('Y') >= 0;
  let k = 0;
  if (order[0].toLowerCase() === 'x') {
    for (let yy = 0; yy < height; yy++) { const y = yr ? height - 1 - yy : yy; for (let xx = 0; xx < width; xx++) out[k++] = y * width + (xr ? width - 1 - xx : xx); }
  } else {
    for (let xx = 0; xx < width; xx++) { const x = xr ? width - 1 - xx : xx; for (let yy = 0; yy < height; yy++) out[k++] = (yr ? height - 1 - yy : yy) * width + x; }
  }
  return out;
}

const orderCache = new WeakMap();
function cachedOrder(img, order) {
  // keep only the most recent order per image (each order array is 4 bytes per pixel)
  const m = orderCache.get(img);
  if (m && m.order === order) return m.idx;
  const idx = orderIndexes(img.width, img.height, order);
  orderCache.set(img, { order, idx });
  return idx;
}

function planesFor(img, mode) {
  if (mode === 'index') {
    if (img.colorType !== 'palette') throw new Error('palette-index mode needs an indexed image');
    const N = img.width * img.height;
    const i = img.samples.subarray(0, N);
    return { r: i, g: i, b: i, a: i, i };
  }
  const p = colorPlanes(img);
  if (img.colorType === 'palette' && !p.i) p.i = img.samples.subarray(0, img.width * img.height);
  return p;
}

/**
 * Extract bytes. opts: { bits (count|{mask}|list), channels (string), bitOrder 'lsb'|'msb', order, prime, shift,
 * step, offset, invert, pixelAlign, limit (0 = all), stripTailZeros, sampleMode 'color'|'index', padding (byte mode) }
 */
export function extractBits(img, opts = {}) {
  const order = opts.order || (img.format === 'bmp' ? 'xY' : 'xy');
  const limit = opts.limit > 0 ? opts.limit : Infinity;
  const msbFirstByte = (opts.bitOrder || 'lsb') === 'lsb';
  const shift = Math.max(0, opts.shift | 0);
  const step = Math.max(1, opts.step | 0 || 1);
  const offset = Math.max(0, opts.offset | 0);
  if (/b/i.test(order)) return byteExtract(img, { ...opts, order, limit, msbFirstByte, shift, step, offset });
  const chans = typeof opts.channels === 'string' || opts.channels == null ? parseChannels(opts.channels || 'rgb') : opts.channels;
  const planes = planesFor(img, opts.sampleMode);
  const defaultIdx = bitIndexes(opts.bits == null ? 1 : opts.bits);
  const chMasks = chans.map(([c, n]) => {
    const arr = planes[c];
    if (!arr) throw new Error(c === 'i' ? 'channel i (palette index) needs an indexed image' : `channel ${c} not available`);
    return [arr, n ? bitIndexes(n) : defaultIdx];
  });
  const idx = cachedOrder(img, order);
  let primes = null;
  if (opts.prime) primes = isPrimeSieve(idx.length);
  const out = [];
  let cur = 0, nb = 0;
  const push = (bit) => {
    cur = msbFirstByte ? cur | (bit << (7 - nb)) : cur | (bit << nb);
    if (++nb === 8) { out.push(cur); cur = 0; nb = 0; }
  };
  for (let i = 0; i < shift; i++) push(0);
  const pixelAlign = !!opts.pixelAlign;
  // exact emulation queue for pixel alignment
  let q = pixelAlign ? new Array(shift).fill(0) : null;
  if (pixelAlign) { out.length = 0; cur = 0; nb = 0; }
  let visited = 0;
  for (let k = 0; k < idx.length && out.length < limit; k++) {
    if (primes && primes[k]) continue;
    if (visited++ < offset) continue;
    if ((visited - 1 - offset) % step) continue;
    const p = idx[k];
    if (!pixelAlign) {
      for (const [arr, bidxs] of chMasks) { const v = arr[p]; for (let j = 0; j < bidxs.length; j++) push((v >> bidxs[j]) & 1); }
    } else {
      for (const [arr, bidxs0] of chMasks) {
        let bidxs = bidxs0;
        if (q.length + bidxs.length > 8) { let st = q.length - 8; if (st < 0) st += bidxs.length; bidxs = st >= 0 ? bidxs.slice(st) : bidxs; }
        const v = arr[p];
        for (const bi of bidxs) q.push((v >> bi) & 1);
      }
      while (q.length >= 8) {
        let byte = 0;
        for (let i = 0; i < 8; i++) { const bit = q.shift(); byte |= msbFirstByte ? bit << (7 - i) : bit << i; }
        out.push(byte);
        if (out.length >= limit) break;
        if (q.length < 8) q.length = 0;
      }
    }
  }
  let data = Uint8Array.from(out.length > limit ? out.slice(0, limit) : out);
  return finish(data, opts);
}

function finish(data, opts) {
  if (opts.stripTailZeros !== false && data.length && data[data.length - 1] === 0) {
    let e = data.length; while (e > 0 && data[e - 1] === 0) e--; data = data.subarray(0, e);
  }
  if (opts.invert) { data = data.slice(); for (let i = 0; i < data.length; i++) data[i] ^= 0xff; }
  return data;
}

/** Byte-mode extraction over stored row bytes (BMP raw order, PNG unfiltered scanlines). */
function byteExtract(img, o) {
  if (!img.rows) throw new Error('byte order needs non-interlaced row data');
  const t = o.order;
  if (!/^(by|yb)$/i.test(t)) throw new Error(`invalid byte order "${t}" (use by bY yb Yb By BY yB YB)`);
  const rowLen = o.padding === false && img.usedRowBytes ? img.usedRowBytes : img.rows[0].length;
  const H = img.height;
  const bidxs = bitIndexes(o.bits == null ? 1 : o.bits);
  const br = t.indexOf('B') >= 0, yr = t.indexOf('Y') >= 0;
  const total = rowLen * H;
  const primes = o.prime ? isPrimeSieve(total) : null;
  const out = [];
  let cur = 0, nb = 0;
  const push = (bit) => { cur = o.msbFirstByte ? cur | (bit << (7 - nb)) : cur | (bit << nb); if (++nb === 8) { out.push(cur); cur = 0; nb = 0; } };
  for (let i = 0; i < o.shift; i++) push(0);
  let k = 0, visited = 0;
  const rowMajor = t[0].toLowerCase() === 'b';
  outer:
  for (let a = 0; a < (rowMajor ? H : rowLen); a++) {
    for (let c = 0; c < (rowMajor ? rowLen : H); c++) {
      const yy = rowMajor ? a : c, bb = rowMajor ? c : a;
      const y = yr ? H - 1 - yy : yy, x = br ? rowLen - 1 - bb : bb;
      const kk = k++;
      if (primes && primes[kk]) continue;
      if (visited++ < o.offset) continue;
      if ((visited - 1 - o.offset) % o.step) continue;
      const v = img.rows[y][x];
      for (const bi of bidxs) push((v >> bi) & 1);
      if (out.length >= o.limit) break outer;
    }
  }
  return finish(Uint8Array.from(out.slice(0, Number.isFinite(o.limit) ? o.limit : out.length)), o);
}

/** Parse a full spec string "b1,rgb,lsb,xy[,prime]" or "r3g2b3,msb,Yx" into extract options. */
export function parseSpec(spec) {
  const o = { bits: 1, channels: 'rgb', bitOrder: 'lsb', order: null, prime: false, pixelAlign: false };
  for (const raw of String(spec).split(',')) {
    const p = raw.trim();
    if (!p) continue;
    let m;
    if ((m = /^b(\d{1,2})(p?)$/i.exec(p)) || (m = /^(\d{1,2})b(p?)$/i.exec(p))) { o.bits = +m[1]; if (m[2]) o.pixelAlign = true; }
    else if ((m = /^b([01]{8}|[01]{16})(p?)$/i.exec(p))) { o.bits = { mask: parseInt(m[1], 2) }; if (m[2]) o.pixelAlign = true; }
    else if ((m = /^bl([\d.]+)$/i.exec(p))) o.bits = m[1].split('.').map(Number);
    else if (/^(lsb|msb)$/i.test(p)) o.bitOrder = p.toLowerCase();
    else if (/^(xy|yx|by|yb)$/i.test(p)) o.order = p;
    else if (/^prime$/i.test(p)) o.prime = true;
    else if (/^([rgbai]\d{1,2})+$/i.test(p) || /^[rgbai]+$/i.test(p)) o.channels = p.toLowerCase();
    else throw new Error(`unrecognised spec part "${p}"`);
  }
  return o;
}

export function specTitle(o) {
  const perCh = typeof o.channels === 'string' && /\d/.test(o.channels);
  const parts = [];
  if (!/b/i.test(o.order || '') && perCh) parts.push(o.channels);
  else { parts.push(bitsTag(o.bits) + (o.pixelAlign ? 'p' : '')); if (!/b/i.test(o.order || '')) parts.push(o.channels); }
  parts.push(o.bitOrder, o.order);
  if (o.prime) parts.push('prime');
  if (o.sampleMode === 'index') parts.push('index');
  return parts.join(',');
}

// ---------------------------------------------------------------------------
// Sweep
// ---------------------------------------------------------------------------

function permutations(s) {
  if (s.length <= 1) return [s];
  const out = new Set();
  for (let i = 0; i < s.length; i++) for (const p of permutations(s.slice(0, i) + s.slice(i + 1))) out.add(s[i] + p);
  return [...out];
}

/** Build the list of configurations for a sweep. */
export function sweepConfigs(img, o = {}) {
  const isBmp = img.format === 'bmp';
  const alpha = img.alphaUsed;
  let orders;
  if (o.orders === 'all' || o.orders == null) orders = isBmp ? BMP_ALL_ORDERS : ALL_ORDERS;
  else if (o.orders === 'auto') orders = isBmp ? ['bY', 'xY'] : ['xy'];
  else orders = String(o.orders).split(/[\s,]+/).filter(Boolean);
  const bitsList = o.bits ? parseBitsSpec(o.bits) : [1, 2, 3, 4, 5, 6, 7, 8];
  let channels;
  if (o.channels && o.channels !== 'default' && o.channels !== 'permutations') channels = String(o.channels).split(/[\s,]+/).filter(Boolean);
  else {
    channels = alpha ? ['r', 'g', 'b', 'a', 'rgb', 'bgr', 'rgba', 'abgr'] : ['r', 'g', 'b', 'rgb', 'bgr'];
    if (o.channels === 'permutations') {
      const set = new Set(channels);
      for (const p of permutations('rgb')) set.add(p);
      if (alpha) for (const p of permutations('rgba')) set.add(p);
      for (const c of ['rg', 'rb', 'gb', 'gr', 'br', 'bg']) set.add(c);
      channels = [...set];
    }
  }
  if (o.paletteIndex !== false && img.colorType === 'palette') channels = channels.concat(['i']);
  const primes = o.prime === 'both' || o.prime == null ? [false, true] : [!!o.prime];
  const aligns = o.pixelAlign === 'both' || o.pixelAlign == null ? [false, true] : [!!o.pixelAlign];
  const bitOrders = o.bitOrder && o.bitOrder !== 'both' ? [o.bitOrder] : ['lsb', 'msb'];
  const out = [];
  const seen = new Set();
  for (const order of orders) for (const prime of primes) for (const bits of bitsList) for (const pa of aligns) {
    const nbits = typeof bits === 'number' ? bits : Array.isArray(bits) ? bits.length : bitIndexes(bits).length;
    if (pa && 8 % nbits === 0) continue;
    const chs = /b/i.test(order) ? [null] : channels;
    for (const ch of chs) for (const bo of bitOrders) {
      const c = { bits, channels: ch || undefined, bitOrder: bo, order, prime, pixelAlign: pa, sampleMode: ch === 'i' ? 'index' : 'color' };
      push(c);
    }
  }
  // extras (no prime, no pixel-align): low-bit-first fields (bit 0 taken first in each n-bit group) and single bit planes 1..7
  if (o.extras !== false && !o.bits) for (const order of orders) {
    if (/b/i.test(order)) continue;
    const extraBits = [];
    for (let n = 2; n <= 8; n++) extraBits.push(Array.from({ length: n }, (_, i) => i));
    for (let k = 1; k <= 7; k++) extraBits.push([k]);
    for (const bits of extraBits) for (const ch of channels) for (const bo of bitOrders) push({ bits, channels: ch, bitOrder: bo, order, prime: false, pixelAlign: false, sampleMode: ch === 'i' ? 'index' : 'color' });
  }
  return out;
  function push(c) {
      if (c.sampleMode === 'index') c.channels = 'i';
      const t = specTitle(c);
      if (seen.has(t)) return;
      seen.add(t);
      c.title = t;
      out.push(c);
  }
}

/** Synchronous sweep (small images or tests). Returns ranked, deduplicated results. */
export function sweep(img, o = {}) {
  const it = sweepIter(img, o);
  let r; while (!(r = it.next()).done);
  return r.value;
}

/**
 * Generator form for workers: yields {done,total} progress every chunk; returns { results, total, duplicates }.
 * o.limit = bytes examined per configuration (visible parameter, default 256), o.minScore threshold.
 */
export function* sweepIter(img, o = {}) {
  const configs = sweepConfigs(img, o);
  const limit = o.limit == null ? 256 : o.limit;
  const minScore = o.minScore == null ? 30 : o.minScore;
  const cache = new Map();
  const results = [];
  let dups = 0;
  const chunk = o.chunkSize || 64;
  for (let i = 0; i < configs.length; i++) {
    const c = configs[i];
    let data;
    try { data = extractBits(img, { ...c, limit }); } catch (e) { continue; }
    if (data.length < 2) continue;
    const key = latin1(data);
    if (cache.has(key)) { dups++; cache.get(key).sameAs.push(c.title); continue; }
    const sc = scoreBytes(data);
    const rec = { title: c.title, config: c, data, score: sc.score, labels: sc.labels, text: sc.text, entropy: entropyOf(data), sameAs: [] };
    cache.set(key, rec);
    if (sc.score >= minScore) results.push(rec);
    if ((i + 1) % chunk === 0) yield { done: i + 1, total: configs.length, hits: results.length };
  }
  results.sort((a, b) => b.score - a.score);
  return { results, total: configs.length, duplicates: dups, limit };
}

/** Async sweep with progress callback and cancellation ({aborted}). */
export async function sweepAsync(img, o = {}, onProgress, signal) {
  const it = sweepIter(img, o);
  let r;
  while (!(r = it.next()).done) {
    if (onProgress) onProgress(r.value);
    if (signal && signal.aborted) return { cancelled: true, results: [] };
    await yieldTick();
  }
  return r.value;
}

export { verifyContainer };
