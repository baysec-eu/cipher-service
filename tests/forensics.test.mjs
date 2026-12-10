// Forensics / media correctness test. Exercises the forensics ops through BOTH
// the direct library functions AND applyOperation (named params + defaults), and
// asserts real round-trips / ground truth. Run: node tests/forensics.test.mjs
import { createServer } from 'vite';
import { webcrypto } from 'crypto';

// Polyfill browser APIs (same pattern as test-operations.mjs)
Object.defineProperty(globalThis, 'crypto', { value: webcrypto, writable: true, configurable: true });
globalThis.window = { crypto: webcrypto };
globalThis.btoa = (s) => Buffer.from(s, 'binary').toString('base64');
globalThis.atob = (s) => Buffer.from(s, 'base64').toString('binary');

const server = await createServer({ server: { middlewareMode: true } });
const { applyOperation } = await server.ssrLoadModule('./src/lib/index.js');
const F = await server.ssrLoadModule('./src/lib/forensics/forensicsOps.js');
const media = await server.ssrLoadModule('./src/lib/steganography/mediaOps.js');

let pass = 0, fail = 0;
function ok(name, cond, detail = '') {
  if (cond) { pass++; console.log(`PASS  ${name}`); }
  else { fail++; console.log(`FAIL  ${name}${detail ? '  ' + detail : ''}`); }
}
function eq(name, got, want) {
  ok(name, got === want, got === want ? '' : `\n   want=${JSON.stringify(want)}\n   got =${JSON.stringify(String(got)).slice(0, 220)}`);
}

const toHex = (arr) => Buffer.from(arr).toString('hex');

// ---------------------------------------------------------------------------
// Fixtures
// ---------------------------------------------------------------------------
// Minimal valid JPEG with an APP1 EXIF segment carrying Make='Baysec'.
function buildExifJpeg() {
  const u16 = (n) => [(n >> 8) & 0xff, n & 0xff];
  const makeStr = 'Baysec\0';
  const tiff = [0x49, 0x49, 0x2A, 0x00, 0x08, 0x00, 0x00, 0x00]; // 'II', 42, IFD@8
  tiff.push(0x01, 0x00);                                          // 1 entry
  tiff.push(0x0F, 0x01, 0x02, 0x00, 0x07, 0x00, 0x00, 0x00, 26, 0x00, 0x00, 0x00); // Make, ascii, 7, @26
  tiff.push(0x00, 0x00, 0x00, 0x00);                              // next IFD = 0
  for (const c of makeStr) tiff.push(c.charCodeAt(0));
  const payload = [0x45, 0x78, 0x69, 0x66, 0x00, 0x00, ...tiff];  // 'Exif\0\0' + TIFF
  const app1len = payload.length + 2;
  return Uint8Array.from([0xFF, 0xD8, 0xFF, 0xE1, ...u16(app1len), ...payload, 0xFF, 0xD9]);
}

// RGBA carrier with a message planted in the R-channel LSBs (row-major, MSB-first).
function buildLsbCarrier(message, w = 16, h = 16) {
  const rgba = new Uint8ClampedArray(w * h * 4);
  for (let i = 0; i < w * h; i++) {
    rgba[i * 4] = 128; rgba[i * 4 + 1] = 64; rgba[i * 4 + 2] = 200; rgba[i * 4 + 3] = 255;
  }
  const bytes = [...message].map(c => c.charCodeAt(0));
  bytes.push(0); // NUL terminator so extraction stops
  let bit = 0;
  for (const by of bytes) {
    for (let k = 7; k >= 0; k--) {
      const px = bit; // one bit per pixel in R
      rgba[px * 4] = (rgba[px * 4] & ~1) | ((by >> k) & 1);
      bit++;
    }
  }
  return media.encodeImageCarrier(w, h, rgba);
}

// Buffer with an embedded "PNG" (sig + chunk + IEND) at a known offset + trailing.
function buildCarveBuffer() {
  const prefix = new Array(10).fill(0x00);
  const pngSig = [0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A];
  const ihdr = [0x00, 0x00, 0x00, 0x0D, 0x49, 0x48, 0x44, 0x52, // len 13, 'IHDR'
    0, 0, 0, 1, 0, 0, 0, 1, 8, 6, 0, 0, 0, 0x1F, 0x15, 0xC4, 0x89]; // 1x1 + fake crc
  const iend = [0x00, 0x00, 0x00, 0x00, 0x49, 0x45, 0x4E, 0x44, 0xAE, 0x42, 0x60, 0x82];
  const trailing = [...'APPENDED_SECRET'].map(c => c.charCodeAt(0));
  const png = [...pngSig, ...ihdr, ...iend];
  return { buf: Uint8Array.from([...prefix, ...png, ...trailing]), pngOffset: prefix.length, pngLen: png.length };
}

// ===========================================================================
// 1) EXIF extract + remove round-trip (JPEG fixture)
// ===========================================================================
{
  const jpeg = buildExifJpeg();
  const hex = toHex(jpeg);
  const ext = await applyOperation('exif_extract', hex, {});
  ok('exif_extract finds Make=Baysec', ext.includes('Baysec'), ext.slice(0, 120));

  const removed = await applyOperation('exif_remove', hex, { exifOutputFormat: 'hex' });
  ok('exif_remove reports cleaned JPEG', removed.includes('Cleaned JPEG'), removed.slice(0, 80));
  const cleanedHex = removed.trim().split('\n').pop().trim();
  const reExt = await applyOperation('exif_extract', cleanedHex, {});
  ok('exif_remove strips EXIF (no Make after)', !reExt.includes('Baysec'), reExt.slice(0, 120));
  // cleaned image must still start with SOI
  ok('cleaned bytes still a JPEG (FFD8)', cleanedHex.toLowerCase().startsWith('ffd8'), cleanedHex.slice(0, 8));

  // graceful handling on non-image input (no throw, readable message)
  const gentle = await applyOperation('exif_extract', 'just some plain text, not an image', {});
  ok('exif_extract graceful on non-image', typeof gentle === 'string' && /no .*metadata|no readable/i.test(gentle), gentle.slice(0, 80));
}

// ===========================================================================
// 2) QR generate -> parse round-trip
// ===========================================================================
{
  const msgs = ['hello baysec', 'Flag{CTF_2026_fuzzy}', 'https://baysec.eu/insights', '1234567890'];
  for (const m of msgs) {
    const carrier = await applyOperation('qr_generate', m, { qrErrorCorrection: 'M', qrOutput: 'carrier' });
    ok(`qr_generate(carrier) produces SIMG1 for ${JSON.stringify(m).slice(0, 20)}`, carrier.startsWith('SIMG1:'));
    const back = await applyOperation('qr_parse', carrier, {});
    eq(`qr round-trip ${JSON.stringify(m).slice(0, 20)}`, back, m);
  }
  // SVG + data-URL outputs are well-formed strings
  const svg = await applyOperation('qr_generate', 'svg test', { qrOutput: 'svg' });
  ok('qr_generate(svg) is SVG markup', svg.includes('<svg') && svg.includes('</svg>'), svg.slice(0, 40));
  const durl = await applyOperation('qr_generate', 'data url test', { qrOutput: 'dataurl' });
  ok('qr_generate(dataurl) is a data URL', durl.startsWith('data:image/svg+xml;base64,'), durl.slice(0, 40));
  // graceful: parse non-image
  const bad = await applyOperation('qr_parse', 'not an image carrier', {});
  ok('qr_parse graceful on bad input', typeof bad === 'string' && /error|no qr/i.test(bad), bad.slice(0, 80));
}

// ===========================================================================
// 3) ssdeep: identical = 100, similar high, different low, self-consistent
// ===========================================================================
{
  // Deterministic ~24KB buffer
  function mkBuf(seed, len = 24000) {
    const b = new Uint8Array(len); let s = seed >>> 0;
    for (let i = 0; i < len; i++) { s = (Math.imul(s, 1664525) + 1013904223) >>> 0; b[i] = s & 0xff; }
    return b;
  }
  const a = mkBuf(12345);
  const b = a.slice(); // identical
  const c = a.slice(); // near-identical (flip a few bytes in the middle)
  for (let i = 10000; i < 10020; i++) c[i] ^= 0xff;
  // genuinely unrelated: a DIFFERENT generator stream (not a shifted copy of a's LCG)
  function mkBuf2(seed, len = 24000) {
    const b = new Uint8Array(len); let s = seed >>> 0;
    for (let i = 0; i < len; i++) { s = (Math.imul(s, 22695477) + 1) >>> 0; b[i] = (s >>> 16) & 0xff; }
    return b;
  }
  const d = mkBuf2(987654321); // unrelated

  const hA = await applyOperation('ssdeep', toHex(a), {});
  const hB = await applyOperation('ssdeep', toHex(b), {});
  const hC = await applyOperation('ssdeep', toHex(c), {});
  const hD = await applyOperation('ssdeep', toHex(d), {});
  ok('ssdeep hash format blocksize:h1:h2', /^\d+:[^:]*:[^:]*$/.test(hA), hA);
  eq('ssdeep identical inputs -> identical hash', hA, hB);

  const parseScore = (s) => parseInt(String(s).match(/(\d+)\s*\/\s*100/)[1], 10);
  const sIdentical = parseScore(await applyOperation('ssdeep_compare', hA, { ssdeepOther: hB }));
  const sSimilar = parseScore(await applyOperation('ssdeep_compare', hA, { ssdeepOther: hC }));
  const sDifferent = parseScore(await applyOperation('ssdeep_compare', hA, { ssdeepOther: hD }));
  eq('ssdeep_compare identical = 100', sIdentical, 100);
  ok('ssdeep_compare near-identical high (>50)', sSimilar > 50, `score=${sSimilar}`);
  ok('ssdeep_compare unrelated low (<30)', sDifferent < 30, `score=${sDifferent}`);
  ok('ssdeep_compare similar > different', sSimilar > sDifferent, `sim=${sSimilar} diff=${sDifferent}`);
  // graceful: missing second hash
  const g = await applyOperation('ssdeep_compare', hA, {});
  ok('ssdeep_compare graceful without second hash', /error|ssdeepOther/i.test(g), g.slice(0, 60));
}

// ===========================================================================
// 4) carve_files: finds the embedded PNG at the right offset + appended data
// ===========================================================================
{
  const { buf, pngOffset, pngLen } = buildCarveBuffer();
  const report = await applyOperation('carve_files', toHex(buf), { carveAction: 'report' });
  ok('carve_files reports a PNG', report.includes('PNG'), report.slice(0, 120));
  ok(`carve_files finds PNG at offset ${pngOffset}`, new RegExp(`PNG\\s+offset ${pngOffset}\\b`).test(report), report);

  // extract that PNG region (index 0 is the PNG here since it is the first full-signature hit)
  // find index of the PNG line
  const idxMatch = report.match(/\[(\d+)\]\s+PNG/);
  const idx = idxMatch ? parseInt(idxMatch[1], 10) : 0;
  const carved = await applyOperation('carve_files', toHex(buf), { carveAction: 'extract', carveIndex: idx, carveFormat: 'hex' });
  ok('carve extract returns PNG bytes', carved.startsWith('89504e47'), carved.slice(0, 16));
  eq('carve extract length matches', carved.length, pngLen * 2);

  // appended-data detection: a PNG at offset 0 with trailing bytes
  const pngOnly = buf.subarray(pngOffset);
  const rep2 = await applyOperation('carve_files', toHex(pngOnly), { carveAction: 'report' });
  ok('carve detects appended data after PNG EOF', /APPENDED DATA/.test(rep2), rep2.slice(-200));

  // graceful: no signatures
  const none = await applyOperation('carve_files', toHex(Uint8Array.from([1, 2, 3, 4, 5, 6, 7, 8])), { carveAction: 'report' });
  ok('carve graceful when nothing found', /No known file signatures/.test(none), none.slice(0, 80));
}

// ===========================================================================
// 5) bit_plane_view: recovers a planted LSB message
// ===========================================================================
{
  const carrier = buildLsbCarrier('HELLO');
  const out = await applyOperation('bit_plane_view', carrier, { bitChannel: 'r', bitPlane: '0', bitOrder: 'row' });
  ok('bit_plane recovers planted message', out.includes('"HELLO"'), out.slice(0, 200));
  // wrong plane should NOT recover it
  const wrong = await applyOperation('bit_plane_view', carrier, { bitChannel: 'r', bitPlane: '3', bitOrder: 'row' });
  ok('bit_plane wrong plane does not recover HELLO', !wrong.includes('"HELLO"'));
  // graceful: non-carrier input
  const g = await applyOperation('bit_plane_view', 'deadbeef', {});
  ok('bit_plane graceful on non-carrier', /error.*SIMG1|carrier/i.test(g), g.slice(0, 80));
}

// ===========================================================================
// 6) strings_extract: finds a planted string
// ===========================================================================
{
  const noise = [0x00, 0x01, 0x02, 0xFF, 0x7F, 0x80];
  const planted = [...'SECRET_FLAG_42'].map(c => c.charCodeAt(0));
  const buf = Uint8Array.from([...noise, ...planted, 0x00, 0x00, ...[1, 2, 3], ...'ab'.split('').map(c => c.charCodeAt(0))]);
  const out = await applyOperation('strings_extract', toHex(buf), { stringsMinLen: 4, stringsEncoding: 'ascii' });
  ok('strings finds planted string', out.includes('SECRET_FLAG_42'), out.slice(0, 200));
  ok('strings respects min length (drops "ab")', !/\bab\b/.test(out.replace('SECRET_FLAG_42', '')), out.slice(0, 200));

  // UTF-16LE planted string
  const u16 = [];
  for (const c of 'WideChars') { u16.push(c.charCodeAt(0), 0x00); }
  const buf2 = Uint8Array.from([0xFF, 0xFE, ...u16, 0x01, 0x02]);
  const out2 = await applyOperation('strings_extract', toHex(buf2), { stringsMinLen: 4, stringsEncoding: 'unicode' });
  ok('strings finds UTF-16LE string', out2.includes('WideChars'), out2.slice(0, 160));
}

// ===========================================================================
// 7) entropy_map: high-entropy block flagged
// ===========================================================================
{
  // 512 zero bytes (low) + 512 random bytes (high)
  const low = new Uint8Array(512);
  const high = new Uint8Array(512); let s = 7;
  for (let i = 0; i < 512; i++) { s = (Math.imul(s, 1664525) + 1013904223) >>> 0; high[i] = s & 0xff; }
  const buf = Uint8Array.from([...low, ...high]);
  const out = await applyOperation('forensics_entropy_map', toHex(buf), { entropyBlockSize: 256 });
  ok('entropy_map runs and labels bits/byte', out.includes('bits/byte'), out.slice(0, 120));
  ok('entropy_map flags a high-entropy block', out.includes('high'), out.slice(-200));
}

// ===========================================================================
console.log(`\n${'='.repeat(60)}`);
console.log(`Forensics tests: ${pass} passed, ${fail} failed`);
await server.close();
process.exit(fail === 0 ? 0 : 1);
