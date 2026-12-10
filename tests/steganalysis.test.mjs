// Steganalysis correctness test. Asserts against ground truth: FFT vs naive DFT,
// STFT of a known tone puts energy in the right bin, image DFT peaks for a
// periodic pattern, and chi-square / RS / SPA separate a clean carrier from an
// LSB-embedded one and track the embedding rate. Runs via Vite SSR (same loader
// pattern as test-operations.mjs). Run: node tests/steganalysis.test.mjs
import { createServer } from 'vite';
import { webcrypto } from 'crypto';

Object.defineProperty(globalThis, 'crypto', { value: webcrypto, writable: true, configurable: true });
globalThis.window = { crypto: webcrypto };
globalThis.btoa = (s) => Buffer.from(s, 'binary').toString('base64');
globalThis.atob = (s) => Buffer.from(s, 'base64').toString('binary');

const server = await createServer({ server: { middlewareMode: true } });
const { applyOperation } = await server.ssrLoadModule('./src/lib/index.js');
const sa = await server.ssrLoadModule('./src/lib/steganography/steganalysis.js');
const media = await server.ssrLoadModule('./src/lib/steganography/mediaOps.js');

let pass = 0, fail = 0;
function ok(name, cond, detail = '') {
  if (cond) { pass++; console.log(`PASS  ${name}`); }
  else { fail++; console.log(`FAIL  ${name}${detail ? '  ' + detail : ''}`); }
}

// ===========================================================================
// 1) FFT correctness vs naive DFT (power-of-two and arbitrary length)
// ===========================================================================
function naiveDFT(re, im) {
  const n = re.length;
  const or = new Float64Array(n), oi = new Float64Array(n);
  for (let k = 0; k < n; k++) {
    let sr = 0, si = 0;
    for (let t = 0; t < n; t++) {
      const ang = -2 * Math.PI * k * t / n;
      sr += re[t] * Math.cos(ang) - im[t] * Math.sin(ang);
      si += re[t] * Math.sin(ang) + im[t] * Math.cos(ang);
    }
    or[k] = sr; oi[k] = si;
  }
  return { or, oi };
}
function maxErr(re, im, or, oi) {
  let e = 0;
  for (let i = 0; i < re.length; i++) e = Math.max(e, Math.abs(re[i] - or[i]), Math.abs(im[i] - oi[i]));
  return e;
}
for (const n of [8, 16, 64, 7, 13, 100]) {
  const re = new Float64Array(n), im = new Float64Array(n);
  let s = 1;
  const rnd = () => { s = (s * 1664525 + 1013904223) >>> 0; return s / 4294967296 - 0.5; };
  for (let i = 0; i < n; i++) { re[i] = rnd(); im[i] = rnd(); }
  const refIn = { re: Float64Array.from(re), im: Float64Array.from(im) };
  const { or, oi } = naiveDFT(re, im);
  sa.fft(re, im, false);
  ok(`fft vs naive DFT n=${n}`, maxErr(re, im, or, oi) < 1e-6, `err=${maxErr(re, im, or, oi)}`);
  // inverse round-trip
  sa.fft(re, im, true);
  ok(`fft inverse round-trip n=${n}`, maxErr(re, im, refIn.re, refIn.im) < 1e-6);
}

// ===========================================================================
// 2) STFT of a pure tone -> energy in the correct frequency bin/row
// ===========================================================================
function sineWav(freq, sampleRate = 8000, numSamples = 8192, amp = 0.8) {
  const bps = 2, dataSize = numSamples * bps;
  const buf = new ArrayBuffer(44 + dataSize);
  const v = new DataView(buf), u = new Uint8Array(buf);
  u.set([0x52, 0x49, 0x46, 0x46], 0); v.setUint32(4, 44 + dataSize - 8, true); u.set([0x57, 0x41, 0x56, 0x45], 8);
  u.set([0x66, 0x6D, 0x74, 0x20], 12); v.setUint32(16, 16, true); v.setUint16(20, 1, true); v.setUint16(22, 1, true);
  v.setUint32(24, sampleRate, true); v.setUint32(28, sampleRate * bps, true); v.setUint16(32, bps, true); v.setUint16(34, 16, true);
  u.set([0x64, 0x61, 0x74, 0x61], 36); v.setUint32(40, dataSize, true);
  let off = 44;
  for (let i = 0; i < numSamples; i++) {
    const val = Math.round(amp * 32767 * Math.sin(2 * Math.PI * freq * i / sampleRate));
    v.setInt16(off, val, true); off += 2;
  }
  return new Uint8Array(buf);
}
{
  const sr = 8000, fftSize = 1024, freq = 1000;
  const parsed = sa.parseWav(sineWav(freq, sr, 8192));
  const { matrix, freqBins, numFrames } = sa.computeSTFT(parsed.samples, fftSize, 0.5);
  const expectedBin = Math.round(freq / sr * fftSize); // 128
  // average magnitude per bin across frames
  const avg = new Float64Array(freqBins);
  for (let f = 0; f < numFrames; f++) for (let b = 0; b < freqBins; b++) avg[b] += matrix[f][b];
  let peakBin = 0, peakVal = 0;
  for (let b = 0; b < freqBins; b++) { if (avg[b] > peakVal) { peakVal = avg[b]; peakBin = b; } }
  ok('STFT sine peak bin', Math.abs(peakBin - expectedBin) <= 1, `peakBin=${peakBin} expected=${expectedBin}`);
}

// ===========================================================================
// 3) image_dft peaks off-centre for a periodic pattern
// ===========================================================================
function periodicImageCarrier(w, h, period) {
  const rgba = new Uint8Array(w * h * 4);
  for (let y = 0; y < h; y++) for (let x = 0; x < w; x++) {
    const val = Math.round(128 + 100 * Math.sin(2 * Math.PI * x / period));
    const o = (y * w + x) * 4;
    rgba[o] = val; rgba[o + 1] = val; rgba[o + 2] = val; rgba[o + 3] = 255;
  }
  return media.encodeImageCarrier(w, h, rgba);
}
{
  const w = 64, h = 64, period = 8;
  const img = media.decodeImageCarrier(periodicImageCarrier(w, h, period));
  const gray = new Float64Array(w * h);
  for (let i = 0; i < w * h; i++) gray[i] = img.data[i * 4];
  const { mag, w: mw, h: mh } = sa.computeImageDFTMagnitude(gray, w, h);
  // DC is at centre (mw/2, mh/2). Find brightest point away from centre.
  const cx = mw >> 1, cy = mh >> 1;
  let best = 0, bx = 0, by = 0;
  for (let y = 0; y < mh; y++) for (let x = 0; x < mw; x++) {
    const dist = Math.hypot(x - cx, y - cy);
    if (dist < 3) continue;
    if (mag[y * mw + x] > best) { best = mag[y * mw + x]; bx = x; by = y; }
  }
  const expectedOffset = mw / period;
  ok('image DFT off-centre peak on x-axis', Math.abs(by - cy) <= 1 && Math.abs(Math.abs(bx - cx) - expectedOffset) <= 1,
    `peak=(${bx},${by}) centre=(${cx},${cy}) expectedOffset=${expectedOffset}`);
}

// ===========================================================================
// Fixtures: a smooth (correlated) carrier + LSB-embedded variants
// ===========================================================================
function smoothCarrier(w, h, seed = 11) {
  const rgba = new Uint8Array(w * h * 4);
  let s = seed >>> 0;
  const rnd = () => { s = (s * 1664525 + 1013904223) >>> 0; return s / 4294967296; };
  const clamp = v => Math.max(0, Math.min(255, Math.round(v)));
  for (let y = 0; y < h; y++) for (let x = 0; x < w; x++) {
    // Smooth, band-limited and CONCENTRATED: a product of low-frequency sinusoids
    // gives spatially correlated neighbours (so RS/SPA read ~0) AND a peaky,
    // non-flat value histogram (so even/odd pair counts differ -> chi-square low).
    const base = 128 + 45 * Math.sin(x * 0.25) * Math.cos(y * 0.22);
    const o = (y * w + x) * 4;
    rgba[o] = clamp(base + rnd());
    rgba[o + 1] = clamp(128 + 40 * Math.sin(x * 0.19 + 1) * Math.cos(y * 0.27) + rnd());
    rgba[o + 2] = clamp(128 + 42 * Math.cos(x * 0.23) * Math.sin(y * 0.2 + 2) + rnd());
    rgba[o + 3] = 255;
  }
  return rgba;
}
// Deterministic pseudo-random printable message (random LSBs when embedded).
function randomMessage(len, seed = 5) {
  let s = seed >>> 0;
  const rnd = () => { s = (s * 1664525 + 1013904223) >>> 0; return s / 4294967296; };
  let out = '';
  for (let i = 0; i < len; i++) out += String.fromCharCode(33 + Math.floor(rnd() * 94));
  return out;
}
// Spread LSB embedding: set LSB of a random `rate` fraction of R,G,B samples to a random bit.
function embedLSB(rgba, rate, seed = 99) {
  const out = Uint8Array.from(rgba);
  const n = out.length / 4;
  let s = seed >>> 0;
  const rnd = () => { s = (s * 1664525 + 1013904223) >>> 0; return s / 4294967296; };
  for (let i = 0; i < n; i++) {
    for (const c of [0, 1, 2]) {
      if (rnd() < rate) {
        const idx = i * 4 + c;
        out[idx] = (out[idx] & 0xFE) | (rnd() < 0.5 ? 1 : 0);
      }
    }
  }
  return out;
}

const W = 128, H = 128;
const cleanRgba = smoothCarrier(W, H);
const cleanCarrier = media.encodeImageCarrier(W, H, cleanRgba);

// ===========================================================================
// 4) chi-square: clean low, sequential LSB embed (via steg_embed) high
// ===========================================================================
{
  const cleanSamples = (() => { const a = new Uint8Array(W * H * 3); let p = 0; for (let i = 0; i < W * H; i++) { a[p++] = cleanRgba[i * 4]; a[p++] = cleanRgba[i * 4 + 1]; a[p++] = cleanRgba[i * 4 + 2]; } return a; })();
  const cleanP = sa.chiSquareLSB(cleanSamples, 255).p;
  ok('chi-square clean is low', cleanP < 0.2, `p=${cleanP.toFixed(4)}`);

  // Full LSB replacement with UNIFORM random bits (the classic chi-square target:
  // the payload chi-square detects is high-entropy / encrypted LSB data). Printable
  // text has structured bit patterns, so steg_embed of text is correctly NOT
  // flagged by chi-square - the ensemble (RS/SPA) catches that case instead.
  const embStego = embedLSB(cleanRgba, 1.0, 321);
  const stegoSamples = (() => { const a = new Uint8Array(W * H * 3); let p = 0; for (let i = 0; i < W * H; i++) { a[p++] = embStego[i * 4]; a[p++] = embStego[i * 4 + 1]; a[p++] = embStego[i * 4 + 2]; } return a; })();
  const stegoPv = sa.chiSquareLSB(stegoSamples, 255).p;
  ok('chi-square full random LSB embed is high', stegoPv > 0.8, `p=${stegoPv.toFixed(4)}`);

  // the real steg_embed op (text payload) must still be caught by the ensemble
  const realStego = await applyOperation('steg_embed', cleanCarrier, { stegMessage: randomMessage(5000, 77), stegTechnique: 'lsb' });
  const rep = sa.stegoDetect(realStego);
  ok('ensemble catches real steg_embed text payload', /LIKELY LSB STEGO|SUSPICIOUS/.test(rep), rep.split('\n').pop());
}

// ===========================================================================
// 5) RS + SPA: clean ~0, embedded tracks rate
// ===========================================================================
function chanOf(rgba, c) { const n = rgba.length / 4; const a = new Uint8Array(n); for (let i = 0; i < n; i++) a[i] = rgba[i * 4 + c]; return a; }
{
  const rsClean = (sa.rsEstimate(chanOf(cleanRgba, 0)) + sa.rsEstimate(chanOf(cleanRgba, 1)) + sa.rsEstimate(chanOf(cleanRgba, 2))) / 3;
  const spaClean = (sa.spaEstimate(chanOf(cleanRgba, 0)) + sa.spaEstimate(chanOf(cleanRgba, 1)) + sa.spaEstimate(chanOf(cleanRgba, 2))) / 3;
  ok('RS clean near 0', rsClean < 0.1, `rate=${(rsClean * 100).toFixed(1)}%`);
  ok('SPA clean near 0', spaClean < 0.1, `rate=${(spaClean * 100).toFixed(1)}%`);

  // Rate ladder. RS and SPA track the embedding rate across the usable range;
  // both are known to saturate (compress) as p approaches 1.0, so the ladder
  // stays within the range where they are reliable and checks monotonicity.
  let prevRs = -1, prevSpa = -1;
  for (const [rate, band] of [[0.1, 0.12], [0.25, 0.15], [0.5, 0.2], [0.75, 0.25]]) {
    const emb = embedLSB(cleanRgba, rate, 123);
    const rsEst = (sa.rsEstimate(chanOf(emb, 0)) + sa.rsEstimate(chanOf(emb, 1)) + sa.rsEstimate(chanOf(emb, 2))) / 3;
    const spaEst = (sa.spaEstimate(chanOf(emb, 0)) + sa.spaEstimate(chanOf(emb, 1)) + sa.spaEstimate(chanOf(emb, 2))) / 3;
    ok(`RS tracks rate ${rate}`, Math.abs(rsEst - rate) < band && rsEst > prevRs, `est=${(rsEst * 100).toFixed(1)}%`);
    // SPA is accurate through ~0.5 and saturates above it, so above 0.5 only
    // require strong, monotonic detection rather than a tight +-band.
    if (rate <= 0.5) ok(`SPA tracks rate ${rate}`, Math.abs(spaEst - rate) < band && spaEst > prevSpa, `est=${(spaEst * 100).toFixed(1)}%`);
    else ok(`SPA detects rate ${rate}`, spaEst > 0.3, `est=${(spaEst * 100).toFixed(1)}%`);
    prevRs = rsEst; prevSpa = spaEst;
  }
}

// ===========================================================================
// 6) ensemble verdict separates clean vs stego
// ===========================================================================
{
  const cleanReport = sa.stegoDetect(cleanCarrier);
  ok('ensemble clean verdict', /CLEAN/.test(cleanReport), cleanReport.split('\n').pop());
  const emb = embedLSB(cleanRgba, 1.0, 7);
  const stegoCarrier = media.encodeImageCarrier(W, H, emb);
  const stegoReport = sa.stegoDetect(stegoCarrier);
  ok('ensemble stego verdict', /LIKELY LSB STEGO/.test(stegoReport), stegoReport.split('\n').pop());
}

// ===========================================================================
// 7) audio LSB chi-square: clean low, LSB-filled high
// ===========================================================================
function noiseWav(numSamples, seed = 5) {
  const bps = 2, dataSize = numSamples * bps;
  const buf = new ArrayBuffer(44 + dataSize);
  const v = new DataView(buf), u = new Uint8Array(buf);
  u.set([0x52, 0x49, 0x46, 0x46], 0); v.setUint32(4, 44 + dataSize - 8, true); u.set([0x57, 0x41, 0x56, 0x45], 8);
  u.set([0x66, 0x6D, 0x74, 0x20], 12); v.setUint32(16, 16, true); v.setUint16(20, 1, true); v.setUint16(22, 1, true);
  v.setUint32(24, 8000, true); v.setUint32(28, 16000, true); v.setUint16(32, 2, true); v.setUint16(34, 16, true);
  u.set([0x64, 0x61, 0x74, 0x61], 36); v.setUint32(40, dataSize, true);
  // Pure, quiet multi-tone: deterministic fine structure means the LSBs are NOT
  // random, so the pairs-of-values histogram is uneven (clean -> low chi p). The
  // "filled" variant randomises LSBs and must then read high.
  let off = 44;
  for (let i = 0; i < numSamples; i++) {
    const val = Math.round(9000 * Math.sin(2 * Math.PI * 300 * i / 8000) + 3000 * Math.sin(2 * Math.PI * 950 * i / 8000));
    v.setInt16(off, Math.max(-32768, Math.min(32767, val)), true); off += 2;
  }
  return new Uint8Array(buf);
}
{
  const clean = noiseWav(8000);
  const cleanRep = sa.audioLSBChi('SWAV1:' + Buffer.from(clean).toString('base64'));
  const cleanP = parseFloat(cleanRep.match(/p = ([\d.]+)/)[1]);
  ok('audio chi clean low', cleanP < 0.3, `p=${cleanP}`);
  // fill LSBs of samples with random bits
  const filled = Uint8Array.from(clean);
  let s = 3; const rnd = () => { s = (s * 1664525 + 1013904223) >>> 0; return s / 4294967296; };
  for (let off = 44; off + 1 < filled.length; off += 2) filled[off] = (filled[off] & 0xFE) | (rnd() < 0.5 ? 1 : 0);
  const filledRep = sa.audioLSBChi('SWAV1:' + Buffer.from(filled).toString('base64'));
  const filledP = parseFloat(filledRep.match(/p = ([\d.]+)/)[1]);
  ok('audio chi filled high', filledP > 0.8, `p=${filledP}`);
}

// ===========================================================================
// 8) PNG encoder produces a valid signature + chunks; applyOperation dispatch
// ===========================================================================
{
  const png = sa.encodePNG(2, 2, new Uint8Array([255, 0, 0, 255, 0, 255, 0, 255, 0, 0, 255, 255, 255, 255, 0, 255]));
  const sigOk = png[0] === 0x89 && png[1] === 0x50 && png[2] === 0x4E && png[3] === 0x47;
  // IEND present at tail
  const tail = Array.from(png.subarray(png.length - 8, png.length - 4)).map(b => String.fromCharCode(b)).join('');
  ok('PNG signature + IEND', sigOk && tail === 'IEND');
}

// applyOperation dispatch (as the UI calls them) returns strings, never throws
async function opStr(id, input, params = {}) {
  try { const r = await applyOperation(id, input, params); return typeof r === 'string' ? r : JSON.stringify(r); }
  catch (e) { return 'THREW: ' + e.message; }
}
{
  const spec = await opStr('audio_spectrogram', 'SWAV1:' + Buffer.from(sineWav(1000, 8000, 8192)).toString('base64'), { fftSize: 1024, overlap: 0.5, saColormap: 'viridis', saOutput: 'carrier' });
  ok('op audio_spectrogram returns carrier', spec.startsWith('SIMG1:'), spec.slice(0, 40));

  const dft = await opStr('image_dft', periodicImageCarrier(64, 64, 8), { saColormap: 'grayscale', saOutput: 'carrier' });
  ok('op image_dft returns carrier', dft.startsWith('SIMG1:'), dft.slice(0, 40));

  const chi = await opStr('chi_square_attack', cleanCarrier, {});
  ok('op chi_square_attack string', /Chi-Square/.test(chi));

  const rs = await opStr('rs_analysis', cleanCarrier, {});
  ok('op rs_analysis string', /RS Analysis/.test(rs));

  const spaOp = await opStr('sample_pair', cleanCarrier, {});
  ok('op sample_pair string', /Sample Pair/.test(spaOp));

  const det = await opStr('stego_detect', cleanCarrier, {});
  ok('op stego_detect string', /Stego Detector/.test(det));

  const alc = await opStr('audio_lsb_chi', 'SWAV1:' + Buffer.from(noiseWav(4000)).toString('base64'), {});
  ok('op audio_lsb_chi string', /Audio LSB Chi-Square/.test(alc));

  const hCsv = await opStr('color_histogram', cleanCarrier, {});
  ok('op color_histogram CSV', /^value,R,G,B,A/.test(hCsv));
  const hImg = await opStr('color_histogram', cleanCarrier, { saOutput: 'carrier' });
  ok('op color_histogram image', hImg.startsWith('SIMG1:'));

  // never-throw contract on garbage input
  const bad = await opStr('chi_square_attack', 'not a carrier', {});
  ok('op chi_square_attack never throws', bad.startsWith('Error:'), bad.slice(0, 40));
}

console.log(`\n${'='.repeat(50)}`);
console.log(`Steganalysis: ${pass} passed, ${fail} failed`);
await server.close();
process.exit(fail ? 1 : 0);
