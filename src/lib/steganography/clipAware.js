/**
 * Clip-aware tile embedding shared by the DCT (8x8) and DWT (4x4 Haar) techniques.
 *
 * Each tile of one channel is transformed; message bits set the parity of fixed
 * coefficients (nearest multiple of quantStep with the right parity). A tile is used
 * only if, after the inverse transform and rounding, every pixel stays in 1..254 and
 * its bits read back. A tile that would clip by a few levels is shifted as a whole
 * (the DC / LL term carries no data) by at most maxNudge levels; otherwise it is
 * skipped and marked by pushing its pixel nearest a bound onto that bound. The
 * extractor skips every tile holding a 0 or 255, so it recomputes the same tile list
 * from the image alone.
 *
 * Header: 8-bit tag + 24-bit length (MSB first). Data bits are XORed with a fixed
 * keystream so clipping behaves the same whatever the payload looks like (capacity
 * measured with a test payload then holds for real payloads too).
 */

const keystream = (n) => { const k = new Uint8Array(n); let x = 0x2545f491; for (let i = 0; i < n; i++) { x ^= x << 13; x >>>= 0; x ^= x >>> 17; x ^= x << 5; x >>>= 0; k[i] = x & 1; } return k; };
const parityBit = (c, q) => Math.abs(Math.round(c / q)) % 2;
function setParity(c, bit, q) { const k = Math.round(c / q); if (Math.abs(k) % 2 === bit) return k * q; return (c / q >= k ? k + 1 : k - 1) * q; }

/**
 * @param {{ size: number, fwd: (px: Float64Array, out: Float64Array) => void, inv: (co: Float64Array, out: Float64Array) => void, positions: number[], tag: number }} codec
 */
export function makeTileCodec(codec) {
  const { size, fwd, inv, positions, tag } = codec;
  const N = size * size;
  const read = (pixels, width, tx, ty, channel, out) => { for (let y = 0; y < size; y++) for (let x = 0; x < size; x++) out[y * size + x] = pixels[((ty * size + y) * width + tx * size + x) * 4 + channel]; };
  const extreme = (px) => { for (let i = 0; i < N; i++) if (px[i] === 0 || px[i] === 255) return true; return false; };
  const dims = (imageData, pixels) => ({ width: imageData.width || Math.round(Math.sqrt(pixels.length / 4)), height: imageData.height || Math.round(Math.sqrt(pixels.length / 4)) });

  function embed(imageData, message, { channel = 1, quantStep = 16, maxNudge = 8 } = {}) {
    const pixels = imageData.data ? new Uint8Array(imageData.data) : new Uint8Array(imageData);
    const { width, height } = dims(imageData, pixels);
    const bytes = typeof message === 'string' ? new TextEncoder().encode(message) : new Uint8Array(message);
    if (bytes.length >= 1 << 24) throw new Error('Message too large for the header (16 MB).');
    const head = ((tag << 24) | bytes.length) >>> 0;
    const ks = keystream(bytes.length * 8);
    const bits = new Uint8Array(32 + bytes.length * 8);
    for (let i = 0; i < 32; i++) bits[i] = (head >>> (31 - i)) & 1;
    for (let i = 0; i < bytes.length; i++) for (let k = 0; k < 8; k++) bits[32 + i * 8 + k] = ((bytes[i] >> (7 - k)) & 1) ^ ks[i * 8 + k];
    const tw = Math.floor(width / size), th = Math.floor(height / size);
    const px = new Float64Array(N), co = new Float64Array(N), rec = new Float64Array(N), chk = new Float64Array(N), rnd = new Float64Array(N);
    let bi = 0;
    for (let ty = 0; ty < th && bi < bits.length; ty++) for (let tx = 0; tx < tw && bi < bits.length; tx++) {
      read(pixels, width, tx, ty, channel, px);
      if (extreme(px)) continue;
      fwd(px, co);
      const n = Math.min(positions.length, bits.length - bi);
      for (let k = 0; k < n; k++) co[positions[k]] = setParity(co[positions[k]], bits[bi + k], quantStep);
      inv(co, rec);
      let mn = Infinity, mx = -Infinity; for (let i = 0; i < N; i++) { if (rec[i] < mn) mn = rec[i]; if (rec[i] > mx) mx = rec[i]; }
      const shift = mx > 254.4 ? 254.4 - mx : mn < 0.6 ? 0.6 - mn : 0;
      if (shift && Math.abs(shift) <= maxNudge && mx - mn < 253.8) for (let i = 0; i < N; i++) rec[i] += shift;
      let ok = true;
      for (let i = 0; i < N; i++) { const r = Math.round(rec[i]); if (r < 1 || r > 254) { ok = false; break; } rnd[i] = r; }
      if (ok) { fwd(rnd, chk); for (let k = 0; k < n; k++) if (parityBit(chk[positions[k]], quantStep) !== bits[bi + k]) { ok = false; break; } }
      const at = (i) => ((ty * size + Math.floor(i / size)) * width + tx * size + (i % size)) * 4 + channel;
      if (ok) { for (let i = 0; i < N; i++) pixels[at(i)] = rnd[i]; bi += n; }
      else { let hi = 0, lo = 0; for (let i = 1; i < N; i++) { if (px[i] > px[hi]) hi = i; if (px[i] < px[lo]) lo = i; } if (255 - px[hi] <= px[lo]) pixels[at(hi)] = 255; else pixels[at(lo)] = 0; }
    }
    if (bi < bits.length) throw new Error(`Message too large. This image holds about ${Math.max(0, Math.floor((bi - 32) / 8))} bytes here (tiles that would clip are skipped).`);
    return pixels;
  }

  function bitsOf(pixels, width, height, channel, quantStep, count) {
    const tw = Math.floor(width / size), th = Math.floor(height / size);
    const px = new Float64Array(N), co = new Float64Array(N), out = new Uint8Array(count);
    let bi = 0;
    for (let ty = 0; ty < th && bi < count; ty++) for (let tx = 0; tx < tw && bi < count; tx++) {
      read(pixels, width, tx, ty, channel, px);
      if (extreme(px)) continue;
      fwd(px, co);
      for (let k = 0; k < positions.length && bi < count; k++) out[bi++] = parityBit(co[positions[k]], quantStep);
    }
    return bi < count ? null : out;
  }

  /** Returns the message, or null when the image carries no header with this tag. */
  function extract(imageData, { channel = 1, quantStep = 16 } = {}) {
    const pixels = imageData.data ? new Uint8Array(imageData.data) : new Uint8Array(imageData);
    const { width, height } = dims(imageData, pixels);
    const h0 = bitsOf(pixels, width, height, channel, quantStep, 32);
    if (!h0) return null;
    let h = 0; for (let i = 0; i < 32; i++) h = ((h << 1) | h0[i]) >>> 0;
    if (h >>> 24 !== tag) return null;
    const len = h & 0xffffff;
    if (!len) throw new Error('Invalid message length detected. Image may not contain embedded data.');
    const all = bitsOf(pixels, width, height, channel, quantStep, 32 + len * 8);
    if (!all) throw new Error('Invalid message length detected. Image may not contain embedded data.');
    const ks = keystream(len * 8), out = new Uint8Array(len);
    for (let i = 0; i < len; i++) { let b = 0; for (let k = 0; k < 8; k++) b = (b << 1) | (all[32 + i * 8 + k] ^ ks[i * 8 + k]); out[i] = b; }
    return new TextDecoder().decode(out);
  }

  /** Bits available on this image before embedding (tiles without 0 / 255), an upper bound. */
  function rawCapacityBits(imageData, { channel = 1 } = {}) {
    const pixels = imageData.data ? imageData.data : imageData;
    const { width, height } = dims(imageData, pixels);
    const tw = Math.floor(width / size), th = Math.floor(height / size), px = new Float64Array(N);
    let n = 0; for (let ty = 0; ty < th; ty++) for (let tx = 0; tx < tw; tx++) { read(pixels, width, tx, ty, channel, px); if (!extreme(px)) n++; }
    return n * positions.length;
  }

  return { embed, extract, rawCapacityBits };
}


/**
 * Split a luminance change d of one pixel over R, G, B so that R + 2G + B grows by exactly 4d (Y = sum >> 2
 * then grows by d) and every channel stays inside the band. Equal shares first (grey stays grey); channels at
 * the band edge pass their share to the others. Writes [dr, dg, db] into out; false when impossible.
 */
function alloc(px, p, d, g, out, maxCh = 255) {
  // maxCh: no channel may move by more than this (saturated colours must not dump the whole change into one channel)
  const lo = [Math.max(g - px[p], -maxCh), Math.max(g - px[p + 1], -maxCh), Math.max(g - px[p + 2], -maxCh)], hi = [Math.min(255 - g - px[p], maxCh), Math.min(255 - g - px[p + 1], maxCh), Math.min(255 - g - px[p + 2], maxCh)];
  const w = [1, 2, 1];
  for (let c = 0; c < 3; c++) out[c] = Math.max(lo[c], Math.min(hi[c], d));
  let r = 4 * d - (out[0] + 2 * out[1] + out[2]);
  for (let guardIt = 0; r !== 0 && guardIt < 1024; guardIt++) {
    const s = r > 0 ? 1 : -1; let moved = false;
    // G moves Y twice as fast; use it while the residual is at least 2
    for (const c of Math.abs(r) >= 2 ? [1, 0, 2] : [0, 2]) {
      const v = out[c] + s;
      if (v >= lo[c] && v <= hi[c]) { out[c] = v; r -= s * w[c]; moved = true; break; }
    }
    if (!moved) return false;
  }
  return r === 0;
}

/**
 * Version 3: the same tile embedding on luminance Y = (R + 2G + B) >> 2, written back by adding the
 * same integer delta to R, G and B (so Y changes by exactly that delta; grey stays grey). A tile is
 * eligible when every Y lies in guard..255-guard: the extractor decides from the stego tile alone and no
 * pixel is pushed to 0 / 255. A tile that cannot carry its bits within that band is made ineligible by
 * moving its pixel nearest the band edge just across it (a few levels).
 */
export function makeLumaCodec(codec) {
  const { size, fwd, inv, positions, tag, flagged = false } = codec;
  const N = size * size;
  // flagged (version 4): the first coefficient of every eligible tile says whether the tile carries data (1)
  // or is skipped (0). Skipping then costs one small coefficient change instead of a marker pixel.
  const fp = positions[0], dpos = flagged ? positions.slice(1) : positions;
  const dims = (imageData, pixels) => ({ width: imageData.width || Math.round(Math.sqrt(pixels.length / 4)), height: imageData.height || Math.round(Math.sqrt(pixels.length / 4)) });
  const Y = (p, i) => (p[i] + 2 * p[i + 1] + p[i + 2]) >> 2;
  const idx = (width, tx, ty, k) => ((ty * size + Math.floor(k / size)) * width + tx * size + (k % size)) * 4;
  const readY = (pixels, width, tx, ty, out) => { for (let k = 0; k < N; k++) out[k] = Y(pixels, idx(width, tx, ty, k)); };
  // Eligible: every Y of the tile inside guard..255-guard. Decided from the stego tile alone.
  const eligibleAt = (pixels, width, tx, ty, g) => { for (let k = 0; k < N; k++) { const v = Y(pixels, idx(width, tx, ty, k)); if (v < g || v > 255 - g) return false; } return true; };

  /** Version 4: set the tile's flag coefficient to 0 (nearest value); true when the stego tile then reads as
   *  skipped (flag 0) or is no longer eligible. Pixels change by the share of one coefficient step. */
  function skipTile(pixels, width, tx, ty, y, quantStep, guard) {
    const co = new Float64Array(N), rec = new Float64Array(N), chk = new Float64Array(N), ny = new Float64Array(N);
    fwd(y, co);
    if (parityBit(co[fp], quantStep) === 0) return true;
    const k0 = Math.round(co[fp] / quantStep);
    // candidate flag values with parity 0, nearest first (k0 +- 1, then +- 3)
    const cands = [k0 - 1, k0 + 1, k0 - 3, k0 + 3].sort((u, v) => Math.abs(u * quantStep - co[fp]) - Math.abs(v * quantStep - co[fp]));
    const save = new Uint8Array(N * 3); for (let i = 0; i < N; i++) { const p = idx(width, tx, ty, i); save[i * 3] = pixels[p]; save[i * 3 + 1] = pixels[p + 1]; save[i * 3 + 2] = pixels[p + 2]; }
    const restore = () => { for (let i = 0; i < N; i++) { const p = idx(width, tx, ty, i); pixels[p] = save[i * 3]; pixels[p + 1] = save[i * 3 + 1]; pixels[p + 2] = save[i * 3 + 2]; } };
    const tmp = new Int16Array(3);
    for (const kk of cands) {
      const c2 = Float64Array.from(co); c2[fp] = kk * quantStep;
      inv(c2, rec);
      // best effort: each pixel moves as far towards its target luminance as its channels allow. Only this skip
      // step is capped (12 levels per channel); data tiles change channels by up to |dY| + 8 levels, which on QA's
      // carriers measured 16-30 at the recommended fill and up to 34 at the maximum.
      for (let i = 0; i < N; i++) {
        const p = idx(width, tx, ty, i); let d = Math.round(rec[i]) - y[i];
        while (d !== 0 && !alloc(pixels, p, d, 0, tmp)) d -= Math.sign(d);
        if (d && Math.max(Math.abs(tmp[0]), Math.abs(tmp[1]), Math.abs(tmp[2])) <= 12) { pixels[p] += tmp[0]; pixels[p + 1] += tmp[1]; pixels[p + 2] += tmp[2]; }
      }
      readY(pixels, width, tx, ty, ny);
      if (!eligibleAt(pixels, width, tx, ty, guard)) return true;
      fwd(ny, chk);
      if (parityBit(chk[fp], quantStep) === 0) return true;
      restore();
    }
    return false;
  }

  function embed(imageData, message, { quantStep = 8, guard = 6, maxNudge = 4 } = {}) {
    const pixels = imageData.data ? new Uint8Array(imageData.data) : new Uint8Array(imageData);
    const { width, height } = dims(imageData, pixels);
    const bytes = typeof message === 'string' ? new TextEncoder().encode(message) : new Uint8Array(message);
    if (bytes.length >= 1 << 24) throw new Error('Message too large for the header (16 MB).');
    const head = ((tag << 24) | bytes.length) >>> 0;
    const ks = keystream(bytes.length * 8);
    const bits = new Uint8Array(32 + bytes.length * 8);
    for (let i = 0; i < 32; i++) bits[i] = (head >>> (31 - i)) & 1;
    for (let i = 0; i < bytes.length; i++) for (let k = 0; k < 8; k++) bits[32 + i * 8 + k] = ((bytes[i] >> (7 - k)) & 1) ^ ks[i * 8 + k];
    const tw = Math.floor(width / size), th = Math.floor(height / size);
    const y = new Float64Array(N), co = new Float64Array(N), rec = new Float64Array(N), chk = new Float64Array(N), rnd = new Float64Array(N);
    const dl = Array.from({ length: N }, () => new Int16Array(3));
    let bi = 0;
    for (let ty = 0; ty < th && bi < bits.length; ty++) for (let tx = 0; tx < tw && bi < bits.length; tx++) {
      if (!eligibleAt(pixels, width, tx, ty, guard)) continue;
      readY(pixels, width, tx, ty, y);
      fwd(y, co);
      const n = Math.min(dpos.length, bits.length - bi);
      const tpos = flagged ? [fp, ...dpos.slice(0, n)] : dpos.slice(0, n);
      const tbits = flagged ? [1, ...bits.subarray(bi, bi + n)] : Array.from(bits.subarray(bi, bi + n));
      for (let k = 0; k < tpos.length; k++) co[tpos[k]] = setParity(co[tpos[k]], tbits[k], quantStep);
      inv(co, rec);
      let mn = Infinity, mx = -Infinity; for (let i = 0; i < N; i++) { if (rec[i] < mn) mn = rec[i]; if (rec[i] > mx) mx = rec[i]; }
      const lo = guard + 0.01, hi = 255 - guard - 0.01;
      const shift = mx > hi ? hi - mx : mn < lo ? lo - mn : 0;
      if (shift && Math.abs(shift) <= maxNudge && mx - mn < hi - lo) for (let i = 0; i < N; i++) rec[i] += shift;
      let ok = true;
      for (let i = 0; i < N && ok; i++) {
        const r = Math.round(rec[i]); if (r < guard || r > 255 - guard) { ok = false; break; } rnd[i] = r;
        const d = r - y[i], p = idx(width, tx, ty, i);
        if (!alloc(pixels, p, d, 0, dl[i], Math.abs(d) + 8)) ok = false;
      }
      // rounding can move a coefficient across its decision boundary: re-project up to 3 times
      for (let pass = 0; ok && pass < 4; pass++) {
        fwd(rnd, chk); let bad = false;
        for (let k = 0; k < tpos.length; k++) if (parityBit(chk[tpos[k]], quantStep) !== tbits[k]) { bad = true; break; }
        if (!bad) break;
        if (pass === 3) { ok = false; break; }
        for (let k = 0; k < tpos.length; k++) chk[tpos[k]] = setParity(chk[tpos[k]], tbits[k], quantStep);
        inv(chk, rec);
        for (let i = 0; i < N && ok; i++) { const r = Math.round(rec[i]); if (r < guard || r > 255 - guard) { ok = false; break; } rnd[i] = r; if (!alloc(pixels, idx(width, tx, ty, i), r - y[i], 0, dl[i], Math.abs(r - y[i]) + 8)) ok = false; }
      }
      if (ok) {
        for (let i = 0; i < N; i++) { const p = idx(width, tx, ty, i); pixels[p] += dl[i][0]; pixels[p + 1] += dl[i][1]; pixels[p + 2] += dl[i][2]; }
        bi += n;
      } else if (flagged && skipTile(pixels, width, tx, ty, y, quantStep, guard)) {
        // skipped by its flag coefficient
      } else {
        // Make the tile ineligible at the least cost: move the luminance of the pixel nearest the band edge
        // just across it (equal R/G/B shares where possible, so grey stays grey).
        const tmp = new Int16Array(3);
        const order = []; for (let i = 0; i < N; i++) { order.push([y[i] - guard + 1, i, -1]); order.push([255 - guard - y[i] + 1, i, 1]); }
        order.sort((u, v) => u[0] - v[0]);
        let marked = false;
        for (const [cost, i, dir] of order) {
          const p = idx(width, tx, ty, i);
          for (let extra = 0; extra < 16 && !marked; extra++) if (alloc(pixels, p, dir * (cost + extra), 0, tmp)) { pixels[p] += tmp[0]; pixels[p + 1] += tmp[1]; pixels[p + 2] += tmp[2]; marked = true; }
          if (marked) break;
        }
        if (!marked) throw new Error('internal: a tile could not be marked as unused');
      }
    }
    if (bi < bits.length) throw new Error(`Message too large. This image holds about ${Math.max(0, Math.floor((bi - 32) / 8))} bytes here (tiles near black or white are not used).`);
    return pixels;
  }

  function bitsOf(pixels, width, height, quantStep, guard, count) {
    const tw = Math.floor(width / size), th = Math.floor(height / size);
    const y = new Float64Array(N), co = new Float64Array(N), out = new Uint8Array(count);
    let bi = 0;
    for (let ty = 0; ty < th && bi < count; ty++) for (let tx = 0; tx < tw && bi < count; tx++) {
      if (!eligibleAt(pixels, width, tx, ty, guard)) continue;
      readY(pixels, width, tx, ty, y);
      fwd(y, co);
      if (flagged && parityBit(co[fp], quantStep) === 0) continue;
      for (let k = 0; k < dpos.length && bi < count; k++) out[bi++] = parityBit(co[dpos[k]], quantStep);
    }
    return bi < count ? null : out;
  }

  function extract(imageData, { quantStep = 8, guard = 6 } = {}) {
    const pixels = imageData.data ? imageData.data : imageData;
    const { width, height } = dims(imageData, pixels);
    const h0 = bitsOf(pixels, width, height, quantStep, guard, 32);
    if (!h0) return null;
    let h = 0; for (let i = 0; i < 32; i++) h = ((h << 1) | h0[i]) >>> 0;
    if (h >>> 24 !== tag) return null;
    const len = h & 0xffffff;
    if (!len) throw new Error('Invalid message length detected. Image may not contain embedded data.');
    const all = bitsOf(pixels, width, height, quantStep, guard, 32 + len * 8);
    if (!all) throw new Error('Invalid message length detected. Image may not contain embedded data.');
    const ks = keystream(len * 8), out = new Uint8Array(len);
    for (let i = 0; i < len; i++) { let b = 0; for (let k = 0; k < 8; k++) b = (b << 1) | (all[32 + i * 8 + k] ^ ks[i * 8 + k]); out[i] = b; }
    return new TextDecoder().decode(out);
  }

  function rawCapacityBits(imageData, { guard = 6 } = {}) {
    const pixels = imageData.data ? imageData.data : imageData;
    const { width, height } = dims(imageData, pixels);
    const tw = Math.floor(width / size), th = Math.floor(height / size), y = new Float64Array(N);
    let n = 0; for (let ty = 0; ty < th; ty++) for (let tx = 0; tx < tw; tx++) if (eligibleAt(pixels, width, tx, ty, guard)) n++;
    return n * dpos.length;
  }
  return { embed, extract, rawCapacityBits };
}

/** Mean SSIM on luminance (8x8 windows) and PSNR over RGB, cover vs stego (RGBA). */
export function imageQuality(a, b, width, height) {
  const Y = (p, i) => 0.299 * p[i] + 0.587 * p[i + 1] + 0.114 * p[i + 2];
  // PSNR over the R, G and B channels (full values, alpha ignored, no premultiplication); SSIM on luminance.
  let mse = 0, maxDelta = 0, changed = 0; const n = width * height;
  for (let i = 0; i < n; i++) { let ch = false; for (let c = 0; c < 3; c++) { const d = a[i * 4 + c] - b[i * 4 + c]; mse += d * d; const ad = d < 0 ? -d : d; if (ad > maxDelta) maxDelta = ad; if (ad) ch = true; } if (ch) changed++; }
  mse /= n * 3;
  const C1 = (0.01 * 255) ** 2, C2 = (0.03 * 255) ** 2; let s = 0, cnt = 0;
  const st = width * height > 1e6 ? 8 : 4; // large images: non-overlapping windows (same mean SSIM within 0.002 on the test set)
  for (let y0 = 0; y0 + 8 <= height; y0 += st) for (let x0 = 0; x0 + 8 <= width; x0 += st) {
    let ma = 0, mb = 0; for (let y = 0; y < 8; y++) for (let x = 0; x < 8; x++) { const i = ((y0 + y) * width + x0 + x) * 4; ma += Y(a, i); mb += Y(b, i); }
    ma /= 64; mb /= 64; let va = 0, vb = 0, cv = 0;
    for (let y = 0; y < 8; y++) for (let x = 0; x < 8; x++) { const i = ((y0 + y) * width + x0 + x) * 4; const da = Y(a, i) - ma, db = Y(b, i) - mb; va += da * da; vb += db * db; cv += da * db; }
    va /= 63; vb /= 63; cv /= 63;
    s += ((2 * ma * mb + C1) * (2 * cv + C2)) / ((ma * ma + mb * mb + C1) * (va + vb + C2)); cnt++;
  }
  return { ssim: cnt ? s / cnt : 1, psnr: mse ? 10 * Math.log10((255 * 255) / mse) : Infinity, maxDelta, changedPixels: changed };
}
