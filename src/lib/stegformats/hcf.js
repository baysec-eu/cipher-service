/**
 * Calibrated adjacency HCF-COM (Ker 2005) for LSB matching (+-1 embedding), pure and
 * worker friendly. +-1 embedding smooths the histogram of adjacent pixel pairs, which
 * lowers the centre of mass of its 2-D characteristic function; dividing by the same
 * measure on a 2x2-downsampled copy (which embedding barely touches) calibrates out
 * the image content.
 *
 * Calibration (QA corpora clean, clean2, clean3, carriers: 19 applicable clean lossless
 * images, same method as the offline reference): lowest clean 0.812 (watercolor.png), next
 * 0.879 (zebra.png), median 1.00. Threshold 0.79 = 0.022 below the lowest clean image.
 * Simulated full-rate +-1 embedding on the same images falls below it on 7 of 19, 50% on
 * none: a value above the threshold is not evidence of a clean file.
 */
export const HCF_THRESHOLD = 0.79;

function fft(re, im) {
  const n = re.length;
  for (let i = 1, j = 0; i < n; i++) { let bit = n >> 1; for (; j & bit; bit >>= 1) j ^= bit; j ^= bit; if (i < j) { let t = re[i]; re[i] = re[j]; re[j] = t; t = im[i]; im[i] = im[j]; im[j] = t; } }
  for (let len = 2; len <= n; len <<= 1) {
    const ang = (-2 * Math.PI) / len, wr = Math.cos(ang), wi = Math.sin(ang);
    for (let i = 0; i < n; i += len) {
      let cr = 1, ci = 0;
      for (let k = 0; k < len / 2; k++) {
        const a = i + k, b = a + len / 2;
        const xr = re[b] * cr - im[b] * ci, xi = re[b] * ci + im[b] * cr;
        re[b] = re[a] - xr; im[b] = im[a] - xi; re[a] += xr; im[a] += xi;
        const t = cr * wr - ci * wi; ci = cr * wi + ci * wr; cr = t;
      }
    }
  }
}

/** Centre of mass of |FFT2| of the horizontal adjacency histogram (indices 0..128, DC removed). */
function com2(ch, w, h) {
  const re = new Float64Array(65536), im = new Float64Array(65536);
  for (let y = 0; y < h; y++) for (let x = 0; x + 1 < w; x++) re[ch[y * w + x] * 256 + ch[y * w + x + 1]]++;
  const rr = new Float64Array(256), ri = new Float64Array(256);
  for (let r = 0; r < 256; r++) { for (let c = 0; c < 256; c++) { rr[c] = re[r * 256 + c]; ri[c] = im[r * 256 + c]; } fft(rr, ri); for (let c = 0; c < 256; c++) { re[r * 256 + c] = rr[c]; im[r * 256 + c] = ri[c]; } }
  let num = 0, den = 0;
  for (let c = 0; c <= 128; c++) {
    for (let r = 0; r < 256; r++) { rr[r] = re[r * 256 + c]; ri[r] = im[r * 256 + c]; }
    fft(rr, ri);
    for (let r = 0; r <= 128; r++) { if (!r && !c) continue; const m = Math.hypot(rr[r], ri[r]); num += (r + c) * m; den += m; }
  }
  return den ? num / den : 0;
}

function down(ch, w, h) {
  const W = w >> 1, H = h >> 1, out = new Uint8Array(W * H);
  for (let y = 0; y < H; y++) for (let x = 0; x < W; x++) { const i = 2 * y * w + 2 * x; out[y * W + x] = (ch[i] + ch[i + 1] + ch[i + w] + ch[i + w + 1]) >> 2; }
  return { ch: out, w: W, h: H };
}

/**
 * img: { width, height, data: RGBA }. Returns { applicable, why?, ratio, perChannel, threshold, below }.
 * Not applicable: images under 128 px, palette-like images (<= 256 colours), flat images.
 */
export function hcfAdjacency(img) {
  const { width: w, height: h, data } = img;
  if (Math.min(w, h) < 128) return { applicable: false, why: 'image smaller than 128 px' };
  const n = w * h;
  const R = new Uint8Array(n), G = new Uint8Array(n), B = new Uint8Array(n);
  let gray = true; const colours = new Set();
  for (let i = 0; i < n; i++) { const o = i * 4; R[i] = data[o]; G[i] = data[o + 1]; B[i] = data[o + 2]; if (gray && (R[i] !== G[i] || G[i] !== B[i])) gray = false; if (colours.size <= 256) colours.add((R[i] << 16) | (G[i] << 8) | B[i]); }
  if (gray ? colours.size < 64 : colours.size <= 256) return { applicable: false, why: `${colours.size} ${gray ? 'grey levels' : 'colours'} (palette-like image; pair statistics do not apply)` };
  const chans = gray ? [G] : [R, G, B];
  const per = chans.map((ch) => { const d = down(ch, w, h); const a = com2(ch, w, h), b = com2(d.ch, d.w, d.h); return b ? a / b : 1; });
  const ratio = per.reduce((s, x) => s + x, 0) / per.length;
  return { applicable: true, ratio, perChannel: per, threshold: HCF_THRESHOLD, below: ratio < HCF_THRESHOLD };
}
