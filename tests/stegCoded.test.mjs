// Coded / robust embedding techniques: "adaptive (coded)" (pixels), "JPEG adaptive (coded)" (DCT coefficients)
// and "survives recompression" (block-mean dither modulation): exact round trips at 10/50/90/100% of the
// verified capacity, keyed path (wrong / missing password -> "Data damaged, wrong password or wrong technique"),
// grey stays grey, alpha unchanged, wet pixels untouched, cross-version fixtures (version 1 headers), JPEG
// validity (repo decoder + an independent decoder when available), recompression survival, own-format
// recognition, Reed-Solomon, and the old techniques through the same registry.
// Run: node tests/stegCoded.test.mjs
import { readFileSync } from 'fs';
import { execFileSync } from 'child_process';
import { webcrypto } from 'crypto';
Object.defineProperty(globalThis, 'crypto', { value: webcrypto, writable: true, configurable: true });
globalThis.btoa = (s) => Buffer.from(s, 'binary').toString('base64');
globalThis.atob = (s) => Buffer.from(s, 'base64').toString('binary');

const L = '../src/lib/';
const M = await import(L + 'steganography/mediaOps.js');
const K = await import(L + 'stegformats/capacity.js');
const S = await import(L + 'steganography/stcSpatial.js');
const J = await import(L + 'steganography/stcJpeg.js');
const RB = await import(L + 'steganography/robustJpeg.js');
const RS = await import(L + 'steganography/reedSolomon.js');
const O = await import(L + 'stegformats/ownReport.js');
const E = await import(L + 'steganography/experimental.js');
const EI = await import(L + 'steganography/experimentalInfo.js');
const { decodeJpegCoefficients } = await import(L + 'stegjpeg/jpegDecode.js');
const { encodeJpegRgba, writeBaselineJpeg } = await import(L + 'stegjpeg/jpegWrite.js');
const { decodeJpegRgba } = await import(L + 'stegjpeg/jpegPixels.js');
const { decodeImageBytes, toRGBA } = await import(L + 'stegpixel/imageDecode.js');

let pass = 0, fail = 0;
function ok(name, cond, detail = '') { if (cond) { pass++; console.log(`PASS  ${name}`); } else { fail++; console.log(`FAIL  ${name}${detail ? '  ' + String(detail).slice(0, 300) : ''}`); } }
const DAMAGED = 'Data damaged, wrong password or wrong technique';
const throwsDamaged = (f) => { try { f(); return false; } catch (e) { return e.message === DAMAGED; } };
const FIX = new URL('./fixtures/', import.meta.url).pathname;
const has = (cmd) => { try { execFileSync('which', [cmd], { stdio: 'pipe' }); return true; } catch (e) { return false; } };

function texture(w, h, seed, { grey = false, alpha = false, sat = false } = {}) {
  const d = new Uint8ClampedArray(w * h * 4); let s = seed;
  const r = () => { s = (s * 1664525 + 1013904223) >>> 0; return s / 4294967296; };
  for (let y = 0; y < h; y++) for (let x = 0; x < w; x++) {
    const o = (y * w + x) * 4, base = 120 + 70 * Math.sin(x / 7) * Math.cos(y / 11) + 40 * (r() - 0.5);
    d[o] = base; d[o + 1] = grey ? base : base + 15 * Math.sin(y / 4); d[o + 2] = grey ? base : base - 20 * Math.cos(x / 5);
    if (sat && x < w / 3) { d[o] = d[o + 1] = d[o + 2] = (y & 8) ? 255 : 0; }
    d[o + 3] = alpha ? (x < w / 4 ? 0 : x < w / 2 ? 128 : 255) : 255;
  }
  return { data: d, width: w, height: h };
}
const carrierOf = (img) => M.encodeImageCarrier(img.width, img.height, img.data);
const txt = (n, seed = 1) => { let s = '', x = seed; for (let i = 0; i < n; i++) { x = (x * 1103515245 + 12345) >>> 0; s += String.fromCharCode(32 + ((x >>> 16) % 95)); } return s; };

// ---- registry ----
ok('experimental ids are listed apart from the regular techniques', EI.EXPERIMENTAL_TECHNIQUES.join() === 'robust_jpeg,robust_jpeg_q80,stc_adaptive,jpeg_stc' && !M.IMAGE_TECHNIQUES.some((t) => EI.isExperimental(t)) && EI.EXPERIMENTAL_LABELS.stc_adaptive === 'Adaptive coded (experimental)');
// largest payload (text bytes) that the embed job verifies: nominal maximum, stepping down 10% while it fails
function verifiedMax(input, tech, pw) {
  let n = Math.max(0, E.experimentalMaxBytes(input, tech) - K.FRAME_OVERHEAD);
  for (let k = 0; k < 8 && n > 0; k++, n = Math.floor(n * 0.9)) { try { if (E.embedExperimentalJob(input, K.framePayload(txt(n, 3)), tech, pw).ok) return n; } catch (e) { /* step down */ } }
  return 0;
}

// ---- adaptive (coded): 10/50/90/100% of verified capacity on colour, grey, alpha, saturated carriers ----
for (const [name, opts] of [['colour', {}], ['grey', { grey: true }], ['alpha', { alpha: true }], ['saturated', { sat: true }]]) {
  const img = texture(96, 80, 3, opts), car = carrierOf(img);
  const vmax = verifiedMax(car, 'stc_adaptive', 'pw');
  ok(`stc ${name}: verified maximum ${vmax} B`, vmax > 0);
  for (const f of [0.1, 0.5, 0.9, 1]) {
    const n = Math.max(1, Math.floor(vmax * f)), framed = K.framePayload(txt(n, n));
    const job = E.embedExperimentalJob(car, framed, 'stc_adaptive', 'pw');
    const back = decodeImageBytes(job.out), px = toRGBA(back);
    let greyKept = true, alphaKept = true, wetKept = true;
    for (let i = 0; i < img.width * img.height; i++) {
      const o = i * 4;
      if (opts.grey && (px[o] !== px[o + 1] || px[o] !== px[o + 2])) greyKept = false;
      if (px[o + 3] !== img.data[o + 3]) alphaKept = false;
      for (let c = 0; c < 3; c++) if ((img.data[o + c] === 0 || img.data[o + c] === 255 || img.data[o + 3] === 0) && px[o + c] !== img.data[o + c]) wetKept = false;
    }
    ok(`stc ${name} ${f * 100}%: PNG read-back exact${opts.grey ? ', grey kept (1 channel)' : ''}, alpha and wet samples unchanged`, job.ok && greyKept && alphaKept && wetKept && (!opts.grey || job.channels === 1) && (!opts.alpha || job.channels === 4));
  }
}
{
  const img = texture(96, 80, 9), framed = K.framePayload('keyed path test');
  const st = { data: S.stcSpatialEmbed(img, framed, { password: 'alpha' }), width: 96, height: 80 };
  ok('stc: right password extracts', S.stcSpatialExtract(st, { password: 'alpha' }) === framed);
  ok('stc: wrong password -> damaged', throwsDamaged(() => S.stcSpatialExtract(st, { password: 'beta' })));
  ok('stc: missing password -> damaged', throwsDamaged(() => S.stcSpatialExtract(st, {})));
  ok('stc: clean image -> damaged', throwsDamaged(() => S.stcSpatialExtract(img, { password: 'alpha' })));
  const pub = { data: S.stcSpatialEmbed(img, framed, {}), width: 96, height: 80 };
  ok('stc: no password = public key, extractable without one', S.stcSpatialExtract(pub, {}) === framed);
  ok('stc: other technique on a coded image -> damaged (robust)', throwsDamaged(() => RB.robustExtract({ ...st, width: 96, height: 80 }, { password: 'alpha' })));
  let diff = 0; const st2 = S.stcSpatialEmbed(img, framed, { password: 'gamma' }); for (let i = 0; i < st2.length; i++) if (st2[i] !== st.data[i]) diff++;
  ok('stc: the path depends on the password (different change sets)', diff > 50, diff);
  for (const h of [7, 12]) { const s2 = { data: S.stcSpatialEmbed(img, framed, { password: 'h', h }), width: 96, height: 80 }; ok(`stc: h=${h} recorded in the header and extracted`, S.stcSpatialExtract(s2, { password: 'h' }) === framed); }
  ok('stc: changes are +-1 only', (() => { for (let i = 0; i < st2.length; i++) if (Math.abs(st2[i] - img.data[i]) > 1) return false; return true; })());
}
// cross-version fixture
{
  const im = decodeImageBytes(new Uint8Array(readFileSync(FIX + 'steg_stc_adaptive_v1.png')));
  const out = S.stcSpatialExtract({ data: new Uint8ClampedArray(toRGBA(im)), width: im.width, height: im.height }, { password: 'fixture-pw' });
  const uf = K.unframePayload(out);
  ok('stc: version-1 fixture still extracts', uf.framed && uf.ok && uf.payload === 'Cipher coded fixture v1 - Zażółć gęślą jaźń', out.slice(0, 60));
}

// ---- JPEG adaptive (coded) ----
{
  const cover = new Uint8Array(readFileSync(FIX + 'coded_cover_progressive.jpg'));
  const cap = J.jpegStcCapacity(cover);
  ok(`jpeg: capacity of a progressive JPEG (${cap.bytes} B, ${cap.nzac} non-zero AC)`, cap.bytes > 100 && cap.progressive);
  const vmax = verifiedMax(cover, 'jpeg_stc', 'pw');
  ok(`jpeg: verified maximum ${vmax} B`, vmax > 0);
  for (const f of [0.1, 0.5, 0.9, 1]) {
    const n = Math.max(1, Math.floor(vmax * f)), framed = K.framePayload(txt(n, 7 + n));
    const job = E.embedExperimentalJob(cover, framed, 'jpeg_stc', 'pw');
    const d = decodeJpegCoefficients(job.out);
    ok(`jpeg ${f * 100}%: read-back exact, valid baseline for the repo decoder, SSIM ${job.quality && job.quality.ssim.toFixed(4)}`, job.ok && d.ok && !d.progressive && job.out[0] === 0xff && job.out[1] === 0xd8 && job.quality.ssim > 0.99);
    if (f === 1 && has('djpeg')) { let okd = true; try { execFileSync('djpeg', ['-outfile', '/dev/null'], { input: Buffer.from(job.out), stdio: ['pipe', 'pipe', 'pipe'] }); } catch (e) { okd = false; } ok('jpeg: output decodes with an independent decoder (djpeg)', okd); }
  }
  const framed = K.framePayload('jpeg keyed');
  const r = J.jpegStcEmbed(cover, framed, { password: 'one' });
  ok('jpeg: wrong password -> damaged', throwsDamaged(() => J.jpegStcExtract(r.jpeg, { password: 'two' })));
  ok('jpeg: clean JPEG -> damaged', throwsDamaged(() => J.jpegStcExtract(cover, { password: 'one' })));
  // only AC coefficients of the luma change, by 1; DC and chroma untouched
  const a = decodeJpegCoefficients(cover), b = decodeJpegCoefficients(r.jpeg);
  let bad = 0, changed = 0;
  for (let c = 0; c < a.components.length; c++) for (let i = 0; i < a.components[c].coeffs.length; i++) { const dlt = b.components[c].coeffs[i] - a.components[c].coeffs[i]; if (dlt) { changed++; if (c > 0 || i % 64 === 0 || Math.abs(dlt) > 1) bad++; } }
  ok(`jpeg: ${changed} luma AC coefficients changed by +-1, DC and chroma untouched`, changed > 0 && bad === 0);
  const rc = J.jpegStcEmbed(cover, framed, { password: 'one', chroma: true });
  ok('jpeg: luma + chroma variant extracts', J.jpegStcExtract(rc.jpeg, { password: 'one' }) === framed);
  const fx = new Uint8Array(readFileSync(FIX + 'steg_jpeg_stc_v1.jpg'));
  const uf = K.unframePayload(J.jpegStcExtract(fx, { password: 'fixture-pw' }));
  ok('jpeg: version-1 fixture still extracts', uf.ok && uf.payload === 'Cipher coded fixture v1 - Zażółć gęślą jaźń');
  // writer: lossless coefficient round trip of a re-written file
  const w = writeBaselineJpeg(a, { keep: cover }), aw = decodeJpegCoefficients(w);
  ok('jpeg writer: coefficients identical after re-writing (progressive -> baseline)', aw.ok && a.components.every((c, i) => c.coeffs.every((v, k) => v === aw.components[i].coeffs[k])));
}

// ---- survives recompression ----
{
  const img = texture(512, 384, 21), framed = K.framePayload('robust test');
  const cap = RB.robustCapacity(img, 1);
  ok(`robust: capacity on 512x384 (${cap.bytes} B of framed text)`, cap.bytes >= framed.length);
  const st = RB.robustEmbed(img, framed, { password: 'pw' });
  ok('robust: exact on the lossless output', RB.robustExtract({ data: st, width: 512, height: 384 }, { password: 'pw' }) === framed);
  for (const [q, sub] of [[70, '420'], [90, '444']]) {
    const px = decodeJpegRgba(encodeJpegRgba(st, 512, 384, { quality: q, subsampling: sub }));
    ok(`robust: survives the tool's JPEG encoder at quality ${q} ${sub}`, RB.robustExtract({ data: px.data, width: 512, height: 384 }, { password: 'pw' }) === framed);
  }
  ok('robust: wrong password -> damaged', throwsDamaged(() => RB.robustExtract({ data: st, width: 512, height: 384 }, { password: 'nope' })));
  ok('robust: clean image -> damaged', throwsDamaged(() => RB.robustExtract(img, { password: 'pw' })));
  const grey = texture(512, 384, 4, { grey: true }); const sg = RB.robustEmbed(grey, framed, {});
  ok('robust: grey stays grey', (() => { for (let i = 0; i < sg.length; i += 4) if (sg[i] !== sg[i + 1] || sg[i] !== sg[i + 2]) return false; return true; })());
  ok('robust: too small an image is refused', (() => { try { RB.robustEmbed(texture(64, 64, 1), framed, {}); return false; } catch (e) { return /too small/.test(e.message); } })());
  const im = decodeImageBytes(new Uint8Array(readFileSync(FIX + 'steg_robust_v1.png')));
  const uf = K.unframePayload(RB.robustExtract({ data: new Uint8ClampedArray(toRGBA(im)), width: im.width, height: im.height }, {}));
  ok('robust: version-1 fixture still extracts', uf.ok && uf.payload === 'robust v1');
  ok('robust: every robust id extracts any profile', E.extractExperimental(M.encodeImageCarrier(512, 384, st), 'robust_jpeg_q80', 'pw') === framed);
  ok('robust: embed job (PNG write + read-back) on the more-capacity profile', E.embedExperimentalJob(M.encodeImageCarrier(512, 384, img.data), framed, 'robust_jpeg_q80', 'pw').ok);
  ok('experimental: wrong password through the job API -> damaged', throwsDamaged(() => E.extractExperimental(M.encodeImageCarrier(512, 384, st), 'robust_jpeg', 'nope')));
}

// ---- own-format recognition ----
{
  const img = texture(96, 80, 5), framed = K.framePayload('own coded secret');
  const pub = { data: S.stcSpatialEmbed(img, framed, {}), width: 96, height: 80 };
  ok('own: the plain check stays without the experimental formats (lazy)', !O.ownImageExtract(pub, []).found.length);
  const r1 = await O.ownImageExtractAll(pub, []);
  ok('own: public-key coded embed is found', r1.found.some((f) => f.technique === 'stc_adaptive' && f.preview === 'own coded secret'), JSON.stringify(r1.found));
  const keyed = { data: S.stcSpatialEmbed(img, framed, { password: 'hunter2' }), width: 96, height: 80 };
  const r2 = await O.ownImageExtractAll(keyed, []);
  ok('own: keyed embed without the password: nothing claimed, says coded embeds need the password', !r2.found.length && r2.codedNote === 'coded embeds need the password');
  const r3 = await O.ownImageExtractAll(keyed, ['x', 'hunter2']);
  ok('own: keyed embed found with the password in the list', r3.found.some((f) => f.technique === 'stc_adaptive' && f.password === 'hunter2'));
  const cover = new Uint8Array(readFileSync(FIX + 'coded_cover_progressive.jpg'));
  const jr = J.jpegStcEmbed(cover, framed, {}).jpeg;
  ok('own: JPEG coded embed (public key) found', (await O.ownJpegExtract(jr, [])).found.some((f) => f.technique === 'jpeg_stc'));
  const jk = J.jpegStcEmbed(cover, framed, { password: 'k9' }).jpeg, rj = await O.ownJpegExtract(jk, []);
  ok('own: keyed JPEG embed not claimed without the password', !rj.found.length && rj.codedNote);
  const big = texture(512, 384, 8), st = RB.robustEmbed(big, K.framePayload('own r'), {});
  const jpg = encodeJpegRgba(st, 512, 384, { quality: 80, subsampling: '420' });
  ok('own: recompression-proof embed found in a re-encoded JPEG', (await O.ownJpegExtract(jpg, [])).found.some((f) => f.technique === 'robust_jpeg'));
  const big2 = texture(512, 384, 12), stp = RB.robustEmbed(big2, K.framePayload('own p'), { password: 'listed' });
  ok('own: recompression-proof PNG with a listed password found', (await O.ownImageExtractAll({ data: stp, width: 512, height: 384 }, ['listed'])).found.some((f) => f.technique === 'robust_jpeg' && f.password === 'listed'));
  ok('own: clean image: nothing found', !(await O.ownImageExtractAll(img, [])).found.length);
}

// ---- Reed-Solomon ----
{
  let good = 0, s = 3; const r = () => { s = (s * 1664525 + 1013904223) >>> 0; return s / 4294967296; };
  for (let t = 0; t < 300; t++) {
    const k = 1 + Math.floor(r() * 100), nsym = 2 * (1 + Math.floor(r() * 30)); const d = Uint8Array.from({ length: k }, () => r() * 256);
    const cw = RS.rsEncode(d, nsym); const e = Math.floor(r() * (nsym / 2 + 1)); const used = new Set();
    for (let i = 0; i < e; i++) { let p; do p = Math.floor(r() * cw.length); while (used.has(p)); used.add(p); cw[p] ^= 1 + Math.floor(r() * 255); }
    const res = RS.rsDecode(cw, nsym); if (res && res.data.every((v, i) => v === d[i])) good++;
  }
  ok('reed-solomon: 300 codewords with up to nsym/2 errors corrected', good === 300, good);
}

// ---- old techniques unaffected (same registry) ----
{
  const img = texture(64, 64, 2);
  for (const t of ['lsb', 'lsb_enhanced', 'pvd', 'adaptive', 'dct', 'dwt']) {
    const framed = K.framePayload('old ' + t);
    const st = M.stegEmbedPixels(img, framed, t, 'pw');
    ok(`old technique ${t} still round-trips`, M.stegExtractPixels({ data: st, width: 64, height: 64 }, t, 'pw') === framed);
  }
  for (const f of ['steg_dct_v2.png', 'steg_dwt_v3.png']) { const im = decodeImageBytes(new Uint8Array(readFileSync(FIX + f))); const out = M.stegExtractPixels({ data: new Uint8ClampedArray(toRGBA(im)), width: im.width, height: im.height }, f.includes('dct') ? 'dct' : 'dwt', ''); ok(`old file ${f} still extracts`, typeof out === 'string' && out.length > 0); }
}

console.log(`\nstegCoded.test.mjs: ${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
