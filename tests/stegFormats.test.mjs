// Correctness tests for the stego format-anomaly / enhancement / audio tooling
// (src/lib/steganography/stegFormats.js). Exercises ops through applyOperation
// exactly as the UI dispatches (named params + defaults) and against the direct
// library functions. Run: node tests/stegFormats.test.mjs
import { createServer } from 'vite';
import { webcrypto } from 'crypto';

Object.defineProperty(globalThis, 'crypto', { value: webcrypto, writable: true, configurable: true });
globalThis.window = { crypto: webcrypto };
globalThis.btoa = (s) => Buffer.from(s, 'binary').toString('base64');
globalThis.atob = (s) => Buffer.from(s, 'base64').toString('binary');

const server = await createServer({ server: { middlewareMode: true } });
const { applyOperation } = await server.ssrLoadModule('./src/lib/index.js');
const media = await server.ssrLoadModule('./src/lib/steganography/mediaOps.js');
const fmt = await server.ssrLoadModule('./src/lib/steganography/stegFormats.js');

let pass = 0, fail = 0;
function ok(name, cond, detail = '') {
  if (cond) { pass++; console.log(`PASS  ${name}`); }
  else { fail++; console.log(`FAIL  ${name}${detail ? '  ' + detail : ''}`); }
}
function eq(name, got, want) {
  ok(name, got === want, got === want ? '' : `\n   want=${JSON.stringify(want)}\n   got =${JSON.stringify(String(got)).slice(0, 220)}`);
}

// ---- CRC-32 (for building valid PNG test fixtures) ----
const CRC = (() => { const t = new Uint32Array(256); for (let n = 0; n < 256; n++) { let c = n; for (let k = 0; k < 8; k++) c = (c & 1) ? (0xEDB88320 ^ (c >>> 1)) : (c >>> 1); t[n] = c >>> 0; } return t; })();
function crc32(b, s = 0, e = b.length) { let c = 0xFFFFFFFF; for (let i = s; i < e; i++) c = CRC[(c ^ b[i]) & 0xff] ^ (c >>> 8); return (c ^ 0xFFFFFFFF) >>> 0; }
const toHex = (b) => Buffer.from(b).toString('hex');

// ---- PNG fixture builder ----
function pngChunk(type, data) {
  const t = [...type].map((c) => c.charCodeAt(0));
  const body = Uint8Array.from([...t, ...data]);
  const crc = crc32(body);
  const len = data.length;
  return Uint8Array.from([(len >>> 24) & 255, (len >>> 16) & 255, (len >>> 8) & 255, len & 255, ...body,
    (crc >>> 24) & 255, (crc >>> 16) & 255, (crc >>> 8) & 255, crc & 255]);
}
function ihdrData(w, h) {
  return [(w >>> 24) & 255, (w >>> 16) & 255, (w >>> 8) & 255, w & 255,
    (h >>> 24) & 255, (h >>> 16) & 255, (h >>> 8) & 255, h & 255, 8, 2, 0, 0, 0];
}
function buildPNG(w, h, extraChunks = [], trailing = []) {
  const sig = [0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A];
  const ihdr = pngChunk('IHDR', ihdrData(w, h));
  const idat = pngChunk('IDAT', [0x78, 0x9c, 0x63, 0x00, 0x00, 0x00, 0x01, 0x00, 0x01]);
  const iend = pngChunk('IEND', []);
  return Uint8Array.from([...sig, ...ihdr, ...extraChunks, ...idat, ...iend, ...trailing]);
}

// ===========================================================================
// chunk_inspect
// ===========================================================================
{
  // Clean PNG: no bad CRC, lists IHDR dims.
  const clean = buildPNG(32, 16);
  const rep = await applyOperation('chunk_inspect', toHex(clean), { bytesFormat: 'hex' });
  ok('chunk_inspect clean PNG lists IHDR 32x16', /IHDR: 32x16/.test(rep), rep.slice(0, 200));
  ok('chunk_inspect clean PNG has no BAD CRC', !/BAD CRC/.test(rep));
  ok('chunk_inspect clean PNG no trailing', /Trailing data after IEND: none/.test(rep));

  // Corrupt the IDAT CRC (last byte of the IDAT chunk's crc) + append trailing data.
  const bad = buildPNG(32, 16, [], [0x53, 0x45, 0x43, 0x52, 0x45, 0x54]); // "SECRET" after IEND
  // IDAT chunk starts after sig(8)+IHDR(12+13+... ) - easier: flip a byte inside the IDAT crc region.
  // Find IDAT by scanning for the ASCII "IDAT".
  let idatPos = -1;
  for (let i = 0; i + 4 <= bad.length; i++) { if (bad[i] === 0x49 && bad[i + 1] === 0x44 && bad[i + 2] === 0x41 && bad[i + 3] === 0x54) { idatPos = i; break; } }
  const idatLen = ((bad[idatPos - 4] << 24) | (bad[idatPos - 3] << 16) | (bad[idatPos - 2] << 8) | bad[idatPos - 1]) >>> 0;
  const crcByte = idatPos + 4 + idatLen; // first CRC byte
  bad[crcByte] ^= 0xff; // corrupt
  const rep2 = await applyOperation('chunk_inspect', toHex(bad), {});
  ok('chunk_inspect flags BAD CRC', /BAD CRC/.test(rep2), rep2.slice(0, 400));
  ok('chunk_inspect flags TRAILING DATA', /TRAILING DATA: 6 bytes after IEND/.test(rep2), rep2.slice(-300));
  ok('chunk_inspect shows trailing ascii SECRET', /SECRET/.test(rep2));

  // Embedded tEXt chunk is surfaced.
  const textChunk = pngChunk('tEXt', [...'Comment'].map((c) => c.charCodeAt(0)).concat([0], [...'hidden-flag'].map((c) => c.charCodeAt(0))));
  const withText = buildPNG(8, 8, [...textChunk]);
  const rep3 = await applyOperation('chunk_inspect', toHex(withText), {});
  ok('chunk_inspect dumps tEXt chunk', /tEXt\s+Comment = hidden-flag/.test(rep3), rep3);
}

// ===========================================================================
// chunk_inspect JPEG
// ===========================================================================
{
  const u16 = (n) => [(n >> 8) & 0xff, n & 0xff];
  const comText = [...'hidden'].map((c) => c.charCodeAt(0));
  const com = [0xFF, 0xFE, ...u16(comText.length + 2), ...comText];
  const sof0 = [0xFF, 0xC0, ...u16(2 + 1 + 2 + 2 + 1 + 3), 8, ...u16(16), ...u16(32), 1, 0x01, 0x11, 0x00];
  const jpeg = Uint8Array.from([0xFF, 0xD8, ...com, ...sof0, 0xFF, 0xD9, 0xAA, 0xBB]);
  const rep = await applyOperation('chunk_inspect', toHex(jpeg), {});
  ok('chunk_inspect JPEG lists COM', /COM \(comment\)/.test(rep), rep);
  ok('chunk_inspect JPEG shows COM text', /COM: hidden/.test(rep));
  ok('chunk_inspect JPEG SOF0 dims', /32x16/.test(rep), rep);
  ok('chunk_inspect JPEG trailing after EOI', /TRAILING DATA: 2 bytes after EOI/.test(rep), rep.slice(-200));
}

// ===========================================================================
// png_fix_dimensions
// ===========================================================================
{
  const trueW = 48, trueH = 24;
  const png = buildPNG(trueW, trueH);
  // Alter the IHDR width field WITHOUT touching the CRC (the CTF scenario).
  const wPos = 16; // sig(8)+len(4)+type(4)
  png[wPos] = 0; png[wPos + 1] = 0; png[wPos + 2] = 0; png[wPos + 3] = 99;
  const rep = await applyOperation('png_fix_dimensions', toHex(png), { bytesFormat: 'hex', pngMaxDim: 64 });
  ok('png_fix detects CRC mismatch', /CRC MISMATCH/.test(rep), rep.slice(0, 300));
  ok('png_fix recovers true dimensions', new RegExp(`Corrected size: ${trueW} x ${trueH}`).test(rep), rep.slice(0, 500));
  ok('png_fix emits a fixed PNG data-URL', /data:image\/png;base64,/.test(rep));

  // Intact PNG: reports that the CRC already matches.
  const intact = buildPNG(10, 20);
  const rep2 = await applyOperation('png_fix_dimensions', toHex(intact), { bytesFormat: 'hex', pngMaxDim: 32 });
  ok('png_fix on intact PNG says dimensions intact', /dimensions look intact|Corrected size: 10 x 20/.test(rep2), rep2.slice(0, 400));
}

// ===========================================================================
// riff_wav_inspect
// ===========================================================================
function floatsToWav(floats, sampleRate, extraTrailing = []) {
  const n = floats.length, dataSize = n * 2;
  const buf = new ArrayBuffer(44 + dataSize); const dv = new DataView(buf); const u = new Uint8Array(buf);
  u.set([0x52, 0x49, 0x46, 0x46], 0); dv.setUint32(4, 36 + dataSize, true); u.set([0x57, 0x41, 0x56, 0x45], 8);
  u.set([0x66, 0x6D, 0x74, 0x20], 12); dv.setUint32(16, 16, true); dv.setUint16(20, 1, true); dv.setUint16(22, 1, true);
  dv.setUint32(24, sampleRate, true); dv.setUint32(28, sampleRate * 2, true); dv.setUint16(32, 2, true); dv.setUint16(34, 16, true);
  u.set([0x64, 0x61, 0x74, 0x61], 36); dv.setUint32(40, dataSize, true);
  for (let i = 0; i < n; i++) { let s = Math.max(-1, Math.min(1, floats[i])); dv.setInt16(44 + i * 2, s < 0 ? s * 32768 : s * 32767, true); }
  return Uint8Array.from([...new Uint8Array(buf), ...extraTrailing]);
}
{
  const wav = floatsToWav(new Float32Array(1000), 8000, [0x41, 0x42, 0x43, 0x44]); // 4 appended bytes "ABCD"
  const carrier = media.encodeAudioCarrier(wav);
  const rep = await applyOperation('riff_wav_inspect', carrier, {});
  ok('riff lists fmt chunk', /'fmt '/.test(rep), rep.slice(0, 300));
  ok('riff lists data chunk', /'data'/.test(rep));
  ok('riff shows sampleRate', /sampleRate=8000/.test(rep), rep);
  ok('riff flags appended data', /APPENDED DATA after the end of the RIFF container \(offset \d+\): 4 bytes/.test(rep), rep.slice(-300));

  // Also accepts raw hex.
  const rep2 = await applyOperation('riff_wav_inspect', toHex(wav), { bytesFormat: 'hex' });
  ok('riff via hex works', /sampleRate=8000/.test(rep2));
}

// ===========================================================================
// image_enhance + ela (emit viewable SIMG1 carriers)
// ===========================================================================
{
  const carrier = media.makeSyntheticImageCarrier(48, 48, 9);
  for (const mode of ['highpass', 'histeq', 'contrast', 'gamma']) {
    const out = await applyOperation('image_enhance', carrier, { enhance: mode, enhanceAmount: 2 });
    const okStr = typeof out === 'string' && out.startsWith('SIMG1:');
    ok(`image_enhance ${mode} returns SIMG1 carrier`, okStr, String(out).slice(0, 80));
    if (okStr) { const dec = media.decodeImageCarrier(out); ok(`image_enhance ${mode} keeps dims`, dec.width === 48 && dec.height === 48); }
  }
  const ela = await applyOperation('ela', carrier, { elaQuality: 75, elaScale: 15 });
  ok('ela returns SIMG1 carrier', typeof ela === 'string' && ela.startsWith('SIMG1:'), String(ela).slice(0, 80));
  if (typeof ela === 'string' && ela.startsWith('SIMG1:')) { const d = media.decodeImageCarrier(ela); ok('ela keeps dims', d.width === 48 && d.height === 48); }
  // defaults omitted
  const ela2 = await applyOperation('ela', carrier, {});
  ok('ela with default params returns SIMG1', typeof ela2 === 'string' && ela2.startsWith('SIMG1:'));
}

// ===========================================================================
// whitespace_stego_encode / _decode round-trip
// ===========================================================================
{
  const cases = [
    ['ascii', 'hidden-flag{CTF}', 'line one\nline two\nline three'],
    ['unicode', 'tajne éñü 你好 \u{1F512}', 'cover'],
    ['empty-cover', 'payload', ''],
    ['short', 'x', ''],
    ['binary-ish', '\x00\x01\x02\xff', 'abc']
  ];
  for (const [label, secret, cover] of cases) {
    const stego = await applyOperation('whitespace_stego_encode', secret, { wsCover: cover });
    const back = await applyOperation('whitespace_stego_decode', stego, {});
    eq(`whitespace round-trip [${label}]`, back, secret);
  }
  // Cover text itself is preserved (visible content unchanged, only trailing ws added).
  const stego = await applyOperation('whitespace_stego_encode', 'hi', { wsCover: 'alpha\nbeta' });
  const visible = stego.split('\n').map((l) => l.replace(/[ \t]+$/, '')).join('\n');
  ok('whitespace preserves visible cover text', visible.startsWith('alpha\nbeta'), visible);
  // Decode with no payload returns a clear note, not a crash.
  const none = await applyOperation('whitespace_stego_decode', 'plain text\nno trailing', {});
  ok('whitespace decode no-payload note', /no trailing-whitespace payload/.test(none), none);
}

// ===========================================================================
// dtmf_decode (synthetic 1-2-3)
// ===========================================================================
function synthDTMF(digits, sampleRate = 8000) {
  const ROW = { '1': 697, '2': 697, '3': 697, '4': 770, '5': 770, '6': 770, '7': 852, '8': 852, '9': 852, '*': 941, '0': 941, '#': 941 };
  const COL = { '1': 1209, '2': 1336, '3': 1477, '4': 1209, '5': 1336, '6': 1477, '7': 1209, '8': 1336, '9': 1477, '*': 1209, '0': 1336, '#': 1477 };
  const out = [];
  const tone = (f1, f2, dur) => { const n = Math.floor(dur * sampleRate); for (let i = 0; i < n; i++) out.push(0.3 * (Math.sin(2 * Math.PI * f1 * i / sampleRate) + Math.sin(2 * Math.PI * f2 * i / sampleRate))); };
  const silence = (dur) => { const n = Math.floor(dur * sampleRate); for (let i = 0; i < n; i++) out.push(0); };
  silence(0.03);
  for (const d of digits) { tone(ROW[d], COL[d], 0.12); silence(0.06); }
  return floatsToWav(Float32Array.from(out), sampleRate);
}
{
  const wav = synthDTMF('123');
  const carrier = media.encodeAudioCarrier(wav);
  const rep = await applyOperation('dtmf_decode', carrier, {});
  ok('dtmf_decode reads 123', /DTMF digits: 123/.test(rep), rep);
  // A different sequence with a repeated digit (separated by silence).
  const wav2 = synthDTMF('5551');
  const rep2 = await applyOperation('dtmf_decode', media.encodeAudioCarrier(wav2), {});
  ok('dtmf_decode reads 5551', /DTMF digits: 5551/.test(rep2), rep2);
}

// ===========================================================================
// morse_audio_decode (synthetic SOS)
// ===========================================================================
function synthMorse(text, sampleRate = 8000, unit = 0.06, freq = 700) {
  const TABLE = { S: '...', O: '---', H: '....', I: '..', E: '.', A: '.-' };
  const out = [];
  const tone = (durUnits) => { const n = Math.floor(durUnits * unit * sampleRate); for (let i = 0; i < n; i++) out.push(0.4 * Math.sin(2 * Math.PI * freq * i / sampleRate)); };
  const gap = (durUnits) => { const n = Math.floor(durUnits * unit * sampleRate); for (let i = 0; i < n; i++) out.push(0); };
  gap(2); // leading silence
  const chars = [...text];
  for (let ci = 0; ci < chars.length; ci++) {
    const code = TABLE[chars[ci]];
    for (let si = 0; si < code.length; si++) {
      tone(code[si] === '-' ? 3 : 1);
      if (si < code.length - 1) gap(1); // intra-character gap
    }
    if (ci < chars.length - 1) gap(3); // inter-character gap
  }
  gap(3); // trailing silence
  return floatsToWav(Float32Array.from(out), sampleRate);
}
{
  const wav = synthMorse('SOS');
  const rep = await applyOperation('morse_audio_decode', media.encodeAudioCarrier(wav), {});
  ok('morse_audio_decode reads SOS', /Morse decode: SOS/.test(rep), rep);
  const rep2 = await applyOperation('morse_audio_decode', media.encodeAudioCarrier(synthMorse('HI')), {});
  ok('morse_audio_decode reads HI', /Morse decode: HI/.test(rep2), rep2);
}

// ===========================================================================
// never-throw guards (bad input returns a string, not an exception)
// ===========================================================================
for (const op of ['chunk_inspect', 'png_fix_dimensions', 'riff_wav_inspect', 'image_enhance', 'ela', 'dtmf_decode', 'morse_audio_decode']) {
  try {
    const out = await applyOperation(op, 'not a real carrier at all', {});
    ok(`${op} never throws on junk input`, typeof out === 'string');
  } catch (e) { fail++; console.log(`FAIL  ${op} threw on junk: ${e.message}`); }
}

{
  // RIFF logical end: the pad byte after an odd-length chunk is not appended data,
  // and bytes after the declared RIFF size are appended even without magic bytes.
  const sf = fmt;
  const mk = (chunks, extra = []) => {
    const body = []; for (const [id, data] of chunks) { const sz = data.length; body.push(...[...id].map((c) => c.charCodeAt(0)), sz & 255, (sz >> 8) & 255, (sz >> 16) & 255, sz >>> 24, ...data); if (sz & 1) body.push(0); }
    const riff = 4 + body.length; return new Uint8Array([0x52, 0x49, 0x46, 0x46, riff & 255, (riff >> 8) & 255, (riff >> 16) & 255, riff >>> 24, 0x57, 0x45, 0x42, 0x50, ...body, ...extra]);
  };
  const oddWebp = mk([['VP8L', [1, 2, 3, 4, 5]]]);
  // Declared RIFF size excludes the pad byte on purpose (some encoders write it this way).
  oddWebp[4] -= 1;
  ok('riff: pad byte after odd chunk is not appended data', sf.riffInspectData(oddWebp).trailing === null, JSON.stringify(sf.riffInspectData(oddWebp).trailing));
  const withTail = mk([['VP8L', [1, 2, 3, 4]]], [0x11, 0x22, 0x33]);
  const t = sf.riffInspectData(withTail).trailing;
  ok('riff: bytes after the declared size are appended (no magic needed)', t && t.length === 3, JSON.stringify(t));
}

console.log(`\n${'='.repeat(50)}`);
console.log(`stegFormats: ${pass} passed, ${fail} failed`);
await server.close();
process.exit(fail ? 1 : 0);
