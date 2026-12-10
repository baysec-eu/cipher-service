// Tests for the Steganography view's pure helper modules (src/lib/stegformats/*):
// container ends (RIFF / IFF pad rules, MP3 end tags), own-embedding detection
// with non-ASCII text, flag finding, legitimate invisible characters, audio LSB
// statistic rules, header dimensions and large-audio heads.
// Run: node tests/stegView.test.mjs
import { createServer } from 'vite';
import { webcrypto } from 'crypto';

Object.defineProperty(globalThis, 'crypto', { value: webcrypto, writable: true, configurable: true });
globalThis.window = { crypto: webcrypto };
globalThis.btoa = (s) => Buffer.from(s, 'binary').toString('base64');
globalThis.atob = (s) => Buffer.from(s, 'base64').toString('binary');

const server = await createServer({ server: { middlewareMode: true, hmr: false, ws: false } });
const C = await server.ssrLoadModule('./src/lib/stegformats/containers.js');
const T = await server.ssrLoadModule('./src/lib/stegformats/trailing.js');
const O = await server.ssrLoadModule('./src/lib/stegformats/ownReport.js');
const S = await server.ssrLoadModule('./src/lib/stegformats/sniff.js');
const L = await server.ssrLoadModule('./src/lib/stegformats/textLegit.js');
const R = await server.ssrLoadModule('./src/lib/stegformats/report.js');
const W = await server.ssrLoadModule('./src/lib/stegformats/wav.js');
const M = await server.ssrLoadModule('./src/lib/steganography/mediaOps.js');
const P = await server.ssrLoadModule('./src/lib/stegformats/pixelReport.js');
const K = await server.ssrLoadModule('./src/lib/stegformats/capacity.js');
const A = await server.ssrLoadModule('./src/lib/stegformats/accounted.js');
const AS = await server.ssrLoadModule('./src/lib/stegformats/audioStream.js');
const SA = await server.ssrLoadModule('./src/lib/stegformats/structureAudit.js');
const VD = await server.ssrLoadModule('./src/lib/stegformats/verdict.js');
const DCT = await server.ssrLoadModule('./src/lib/steganography/dct.js');
const DWT = await server.ssrLoadModule('./src/lib/steganography/dwt.js');
const HC = await server.ssrLoadModule('./src/lib/stegformats/hcf.js');
const SC = await server.ssrLoadModule('./src/lib/stegformats/structureChecks.js');
const CA = await server.ssrLoadModule('./src/lib/steganography/clipAware.js');
const MO = await server.ssrLoadModule('./src/lib/stegaudio/modem.js');
const { default: pako } = await import('pako');

let pass = 0, fail = 0;
function ok(name, cond, detail = '') {
  if (cond) { pass++; console.log(`PASS  ${name}`); }
  else { fail++; console.log(`FAIL  ${name}${detail ? '  ' + String(detail).slice(0, 300) : ''}`); }
}
const ascii = (s) => [...s].map((c) => c.charCodeAt(0));
const u32be = (v) => [v >>> 24, (v >>> 16) & 255, (v >>> 8) & 255, v & 255];

// --- MP3: an ID3v1 tag right after the last frame is part of the file; appended data starts after it
{
  // One valid MPEG-1 Layer III frame header (128 kbps, 44.1 kHz) -> frame length 417 bytes, repeated.
  const frame = new Uint8Array(417); frame.set([0xff, 0xfb, 0x90, 0x00]);
  const frames = []; for (let i = 0; i < 8; i++) frames.push(...frame);
  const tag = new Uint8Array(128); tag.set(ascii('TAG'));
  const zip = [0x50, 0x4b, 0x03, 0x04, ...new Array(41).fill(7)];
  const mp3 = new Uint8Array([...frames, ...tag, ...zip]);
  const r = C.mediaStructure(mp3);
  ok('mp3: trailing data starts after the ID3v1 tag', r.trailing && r.trailing.offset === frames.length + 128 && r.trailing.length === zip.length, JSON.stringify(r.trailing));
  const clean = new Uint8Array([...frames, ...tag]);
  ok('mp3: ID3v1 at the end is not trailing data', !C.mediaStructure(clean).trailing);
}

// --- AIFF: the IFF pad byte after an odd FORM size is not appended data
{
  const comm = [...ascii('COMM'), ...u32be(18), 0, 1, 0, 0, 0, 1, 0, 16, 0x40, 0x0e, 0xac, 0x44, 0, 0, 0, 0, 0, 0];
  const ssnd = [...ascii('SSND'), ...u32be(9), 0, 0, 0, 0, 0, 0, 0, 0, 5];
  const body = [...ascii('AIFF'), ...comm, ...ssnd];
  const form = body.length; // odd on purpose (ssnd body 9 bytes)
  const aiff = new Uint8Array([...ascii('FORM'), ...u32be(form), ...body, 0]);
  ok('aiff: pad byte after odd FORM size is not appended', !C.iffStructure(aiff).trailing, JSON.stringify(C.iffStructure(aiff).trailing));
  const tail = new Uint8Array([...aiff, 1, 2, 3]);
  ok('aiff: bytes after the FORM are appended', C.iffStructure(tail).trailing && C.iffStructure(tail).trailing.length === 3);
}

// --- Own embedding: UTF-8 text with diacritics and emoji is text, not noise
{
  const W0 = 200, H0 = 150, d = new Uint8ClampedArray(W0 * H0 * 4); let s = 9;
  for (let i = 0; i < d.length; i++) { s = (s * 1103515245 + 12345) >>> 0; d[i] = i % 4 === 3 ? 255 : (s >>> 24); }
  const cover = M.encodeImageCarrier(W0, H0, d);
  for (const [tech, msg] of [['lsb', 'Zażółć gęślą jaźń FLAG{pl}'], ['pvd', 'FLAG{emoji} \u{1F511} key'], ['lsb', 'Dag! Ünïcödé ok']]) {
    const st = M.decodeImageCarrier(M.stegEmbedImage(cover, msg, tech, ''));
    const r = O.ownImageExtract({ width: st.width, height: st.height, data: st.data }, []);
    ok(`own embedding found (${tech}, non-ASCII text)`, r.found.some((f) => f.preview === msg), JSON.stringify(r.found.map((f) => f.preview)));
  }
  ok('own embedding: clean image gives nothing', O.ownImageExtract({ width: W0, height: H0, data: d }, []).found.length === 0);
}

// --- Flags: plain, base64-wrapped, nested; random braces are not flags
{
  ok('findFlags: plain flag in nested result', S.findFlags({ a: [{ b: 'x FLAG{abc_1} y' }] }).includes('FLAG{abc_1}'));
  ok('findFlags: base64-wrapped flag', S.findFlags({ Artist: btoa('CTF{b64_wrapped}') }).some((f) => /CTF\{b64_wrapped\}/.test(f)));
  ok('findFlags: random brace text is not a flag', S.findFlags(['Om{Dlj}', "no{'Lw}a]"]).length === 0);
}

// --- Legitimate invisible characters
{
  const t = 'Family \u{1F468}‍\u{1F469}‍\u{1F467}, I ❤️ it. \u{1F3F4}\u{E0067}\u{E0062}\u{E0073}\u{E0063}\u{E0074}\u{E007F} 100 EUR';
  const r = L.legitInvisibles(t);
  ok('legit: ZWJ sequence, VS16, RGI flag tags and NBSP excluded', !/[‍️ ]|[\u{E0000}-\u{E007F}]/u.test(r.residual), JSON.stringify([...r.residual].map((c) => c.codePointAt(0).toString(16))));
  const hidden = 'Hello​‌ world \u{E0046}\u{E004C}';
  const h = L.legitInvisibles(hidden);
  ok('legit: stray zero-width and tag characters remain', /​/.test(h.residual) && /\u{E0046}/u.test(h.residual));
}

// --- Audio LSB statistic: 24-bit not applicable, silence excluded
{
  const n = 44100 * 4;
  const v24 = new Int32Array(n); for (let i = 0; i < n; i++) v24[i] = Math.round(Math.sin(i / 20) * 4e6) + ((i * 7919) & 255);
  ok('audio LSB: 24-bit reported as not applicable', R.audioLsbStat(v24, 24, false).applicable === false);
  const silent = new Int32Array(n); // digital silence only
  ok('audio LSB: silence-only audio is not tested', R.audioLsbStat(silent, 16, false).applicable === false);
}

// --- Header dimensions and large-audio heads
{
  const png = new Uint8Array(33); png.set([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0, 0, 0, 13, ...ascii('IHDR'), ...u32be(12000), ...u32be(12000)]);
  const d = C.imageDims(png);
  ok('imageDims: PNG IHDR size read without decoding', d && d.width === 12000 && d.height === 12000);
  const ch = [new Float32Array(48000).map((_, i) => Math.sin(i / 10) * 0.5)];
  const wav = W.writeWavPcm ? W.writeWavPcm(ch, 48000) : null;
  const big = wav || (() => { const n = 48000; const out = new Uint8Array(44 + n * 2); const v = new DataView(out.buffer); const w4 = (o, t) => [...t].forEach((c, i) => { out[o + i] = c.charCodeAt(0); }); w4(0, 'RIFF'); v.setUint32(4, 36 + n * 2, true); w4(8, 'WAVE'); w4(12, 'fmt '); v.setUint32(16, 16, true); v.setUint16(20, 1, true); v.setUint16(22, 1, true); v.setUint32(24, 48000, true); v.setUint32(28, 96000, true); v.setUint16(32, 2, true); v.setUint16(34, 16, true); w4(36, 'data'); v.setUint32(40, n * 2, true); return out; })();
  const h = W.audioHead(big, 20000);
  ok('audioHead: first N bytes of samples as a valid WAV', h.keptFrames === 10000 && W.decodeWavChannels(h.wav).frames === 10000, JSON.stringify({ kept: h.keptFrames }));
}

// --- Report: unicode tag channel decoded by the text decoders
{
  const smuggled = 'Plain looking text' + [...'FLAG{unicode_tags_77}'].map((c) => String.fromCodePoint(0xe0000 + c.charCodeAt(0))).join('');
  const rows = P.txDecoders(smuggled);
  ok('text decoders: unicode tag channel decoded and verified', rows[0] && rows[0].verified && /FLAG\{unicode_tags_77\}/.test(rows[0].value), JSON.stringify(rows[0]));
}

// --- GIF: the end code after the last pixel is consumed; only real bytes after it are reported
{
  const hex = (h) => new Uint8Array(h.match(/../g).map((x) => parseInt(x, 16)));
  const minimal = hex('47494638396101000100800000000000ffffff2c00000000010001000002024401003b');
  ok('gif: no LZW data after the end code in a normal file', P.pxStructure(minimal).notes.length === 0, JSON.stringify(P.pxStructure(minimal).notes));
  const crafted = hex('47494638396101000100800000000000ffffff2c00000000010001000002054401aabbcc003b');
  ok('gif: 3 real bytes after the end code are reported', P.pxStructure(crafted).notes.some((n) => /3 bytes of LZW data after the end code/.test(n)));
}

// --- Embed framing (length + CRC-32) and verified capacity
{
  const f = K.framePayload('Zażółć FLAG{x}');
  ok('framing round trip', K.unframePayload(f).ok && K.unframePayload(f).payload === 'Zażółć FLAG{x}');
  const bad = f.slice(0, -1) + 'y';
  ok('framing detects damage', K.unframePayload(bad).framed && !K.unframePayload(bad).ok);
  ok('unframed (older) payload still reads', K.unframePayload('plain').ok && !K.unframePayload('plain').framed);
  const W0 = 128, H0 = 128, d = new Uint8ClampedArray(W0 * H0 * 4); let s0 = 5;
  for (let i = 0; i < d.length; i++) { s0 = (s0 * 1103515245 + 12345) >>> 0; d[i] = i % 4 === 3 ? 255 : 40 + ((i >> 2) % W0) + (s0 >>> 28); }
  const car = M.encodeImageCarrier(W0, H0, d);
  for (const t of ['lsb', 'pvd', 'dct']) {
    const cap = K.verifiedCapacity(car, t, '');
    let all = true;
    for (const pct of [0.1, 0.5, 0.9, 1]) {
      const n = Math.max(1, Math.floor(cap.verified * pct)); if (!cap.verified) break;
      const msg = 'x'.repeat(n);
      const fr = K.framePayload(msg); const out = K.unframePayload(M.stegExtractImage(M.stegEmbedImage(car, fr, t, ''), t, ''));
      if (!(out.ok && out.payload === msg)) all = false;
    }
    ok(`verified capacity is byte-exact at 10/50/90/100% (${t}, ${cap.verified} B)`, all);
  }
}

// --- Accounted JPEG ranges: an EXIF thumbnail is structure, not an embedded file
{
  const thumb = [0xff, 0xd8, 0xff, 0xdb, 0, 4, 0, 0, 0xff, 0xd9];
  const exif = [...ascii('Exif'), 0, 0, 0x4d, 0x4d, 0, 42, 0, 0, 0, 8, ...thumb];
  const app1 = [0xff, 0xe1, (exif.length + 2) >> 8, (exif.length + 2) & 255, ...exif];
  const jpg = new Uint8Array([0xff, 0xd8, ...app1, 0xff, 0xda, 0, 2, 1, 2, 3, 0xff, 0xd9]);
  const acc = A.accountedRanges(jpg);
  const at = 2 + 4 + 14;
  ok('accounted: thumbnail inside APP1 EXIF is structure', /EXIF/.test(A.accountedRole(acc, at, thumb.length) || ''), JSON.stringify(acc.ranges));
  const appended = new Uint8Array([...jpg, 0x50, 0x4b, 3, 4, 9, 9]);
  ok('accounted: data after EOI is not accounted', A.accountedRole(A.accountedRanges(appended), jpg.length, 6) === null);
}

// --- Audio: small-amplitude pair test flags 100% LSB replacement, not a clean smooth signal
{
  const n = 44100 * 6, clean = new Int32Array(n); let s1 = 3;
  for (let i = 0; i < n; i++) { s1 = (s1 * 1103515245 + 12345) >>> 0; clean[i] = Math.round(Math.sin(i / 300) * 120 * Math.sin(i / 9000) + ((s1 >>> 16) % 7) - 3); }
  const stego = Int32Array.from(clean, (v, i) => (v & ~1) | ((i * 2654435761) >>> 31));
  const a = R.audioLsbStat(clean, 16, false), b = R.audioLsbStat(stego, 16, false);
  ok('audio pair test: replacement at 100% is flagged', b.level === 'detected', JSON.stringify({ clean: a.pairRatio, stego: b.pairRatio }));
}

// --- Whole-file audio scan: sample-LSB text late in a recording
{
  const frames = 44100 * 30, out = new Uint8Array(44 + frames * 2); const v = new DataView(out.buffer);
  const w4 = (o, t) => [...t].forEach((c, i) => { out[o + i] = c.charCodeAt(0); });
  w4(0, 'RIFF'); v.setUint32(4, 36 + frames * 2, true); w4(8, 'WAVE'); w4(12, 'fmt '); v.setUint32(16, 16, true); v.setUint16(20, 1, true); v.setUint16(22, 1, true); v.setUint32(24, 44100, true); v.setUint32(28, 88200, true); v.setUint16(32, 2, true); v.setUint16(34, 16, true); w4(36, 'data'); v.setUint32(40, frames * 2, true);
  for (let i = 0; i < frames; i++) v.setInt16(44 + i * 2, Math.round(Math.sin(i / 50) * 3000), true);
  const msg = 'FLAG{late_lsb_text} hidden near the end of the file';
  const bits = [...new TextEncoder().encode(msg)].flatMap((c) => [7, 6, 5, 4, 3, 2, 1, 0].map((k) => (c >> k) & 1));
  const start = Math.floor(frames * 0.9);
  bits.forEach((bt, k) => { const p = 44 + (start + k) * 2; const x = v.getInt16(p, true); v.setInt16(p, (x & ~1) | bt, true); });
  const r = AS.wholeAudioScan(out);
  ok('whole-file scan finds sample-LSB text at 90%', r.lsb.some((h) => /FLAG\{late_lsb_text\}/.test(h.text)), JSON.stringify(r.lsb).slice(0, 200));
}


// --- Previous-format Extract: non-ASCII text is judged by code point
ok('isTextLike: Polish and emoji text is text', S.isTextLike('Zażółć gęślą jaźń - tajne') && S.isTextLike('\u{1F512} tajne \u{1F642} wiadomość'));
ok('isTextLike: control bytes are not text', !S.isTextLike('\u0001\u0002\u0003abc\u0004\u0005\u0006\u0007\u0008') && !S.isTextLike('ab�cd'));

// --- Structure audit: accounted objects must fit their declared role
const u32 = (n) => [(n >>> 24) & 255, (n >>> 16) & 255, (n >>> 8) & 255, n & 255];
const ZIPB = [0x50, 0x4b, 3, 4, 20, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 5, 0, 0, 0, 5, 0, 0, 0, 1, 0, 0, 0, 0x61, ...ascii('hello'), 0x50, 0x4b, 1, 2, 20, 0, 20, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 5, 0, 0, 0, 5, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x61, 0x50, 0x4b, 5, 6, 0, 0, 0, 0, 1, 0, 1, 0, 47, 0, 0, 0, 36, 0, 0, 0, 0, 0];
const jpegWithThumb = (thumb) => {
  // TIFF (MM): IFD0 with 0 entries -> IFD1 with JPEGInterchangeFormat / Length
  const ifd1Off = 8 + 2 + 4, dataOff = ifd1Off + 2 + 2 * 12 + 4;
  const tiff = [0x4d, 0x4d, 0, 42, 0, 0, 0, 8, 0, 0, ...u32(ifd1Off), 0, 2, 0x02, 0x01, 0, 4, 0, 0, 0, 1, ...u32(dataOff), 0x02, 0x02, 0, 4, 0, 0, 0, 1, ...u32(thumb.length), 0, 0, 0, 0, ...thumb];
  const exif = [...ascii('Exif'), 0, 0, ...tiff];
  return new Uint8Array([0xff, 0xd8, 0xff, 0xe1, (exif.length + 2) >> 8, (exif.length + 2) & 255, ...exif, 0xff, 0xda, 0, 2, 1, 2, 3, 0xff, 0xd9]);
};
{
  const good = await SA.structureAudit(jpegWithThumb([0xff, 0xd8, 0xff, 0xdb, 0, 4, 0, 0, 0xff, 0xd9]));
  const bad = await SA.structureAudit(jpegWithThumb(ZIPB));
  ok('audit: JPEG thumbnail that is a JPEG passes', good.findings.length === 0, JSON.stringify(good));
  ok('audit: JPEG thumbnail that is a ZIP is a Hit', bad.findings.some((f) => VD.levelOfEvidence(f) === 'hit' && /thumbnail/.test(f.text)), JSON.stringify(bad.findings));
}
const crc32 = K.crc32;
const pngChunk = (type, data) => { const td = new Uint8Array([...ascii(type), ...data]); return [...u32(data.length), ...td, ...u32(crc32(td) >>> 0)]; };
const pngWith = (...chunks) => new Uint8Array([0x89, 0x50, 0x4e, 0x47, 13, 10, 26, 10, ...pngChunk('IHDR', [0, 0, 0, 1, 0, 0, 0, 1, 8, 0, 0, 0, 0]), ...chunks.flat(), ...pngChunk('IDAT', [...pako.deflate(new Uint8Array([0, 0]))]), ...pngChunk('IEND', [])]);
{
  const z = await SA.structureAudit(pngWith(pngChunk('zTXt', [...ascii('Comment'), 0, 0, ...pako.deflate(new Uint8Array(ZIPB))])));
  const t = await SA.structureAudit(pngWith(pngChunk('tEXt', [...ascii('Comment'), 0, ...ascii('made with a camera')])));
  let x = 7; const rnd = Array.from({ length: 10000 }, () => { x = (x * 1103515245 + 12345) >>> 0; return x >>> 24; });
  const p = await SA.structureAudit(pngWith(pngChunk('stEg', rnd)));
  ok('audit: ZIP inside a zTXt chunk is a Hit', z.findings.some((f) => VD.levelOfEvidence(f) === 'hit' && /zTXt/.test(f.text)), JSON.stringify(z.findings));
  ok('audit: plain tEXt passes', t.findings.length === 0, JSON.stringify(t.findings));
  ok('audit: 10 KB high-entropy private chunk is Worth a look', p.findings.some((f) => VD.levelOfEvidence(f) === 'worth' && /high-entropy stEg/.test(f.text)), JSON.stringify(p.findings));
}
{
  // FLAC: STREAMINFO + PICTURE (last) whose data is a ZIP, then the same with a JPEG
  const flac = (img) => { const pic = [...u32(3), ...u32(10), ...ascii('image/jpeg'), ...u32(0), ...new Array(16).fill(0), ...u32(img.length), ...img]; const si = new Array(34).fill(0); si[10] = 0x0a; si[11] = 0xc4; si[12] = 0x42; return new Uint8Array([...ascii('fLaC'), 0, 0, 0, 34, ...si, 0x86, (pic.length >> 16) & 255, (pic.length >> 8) & 255, pic.length & 255, ...pic, 0xff, 0xf8, 0, 0]); };
  const bad = await SA.structureAudit(flac(ZIPB));
  const goodBytes = flac([0xff, 0xd8, 0xff, 0xdb, 0, 4, 0, 0, 0xff, 0xd9]);
  const good = await SA.structureAudit(goodBytes);
  ok('audit: FLAC PICTURE that is a ZIP is a Hit', bad.findings.some((f) => VD.levelOfEvidence(f) === 'hit' && /FLAC PICTURE/.test(f.text)), JSON.stringify(bad.findings));
  ok('audit: FLAC PICTURE with a JPEG passes', good.findings.length === 0, JSON.stringify(good.findings));
}
{
  // Samsung Motion Photo: JPEG + MP4 (ftyp, moov) + SEFH ... SEFT is explained; a ZIP between MP4 and SEF is a Hit
  const box = (t, n) => [...u32(n + 8), ...ascii(t), ...new Array(n).fill(0)];
  const jpg = [0xff, 0xd8, 0xff, 0xda, 0, 2, 1, 2, 0xff, 0xd9];
  const mp4 = [...box('ftyp', 8), ...box('moov', 16)];
  const sef = [...ascii('SEFH'), 0, 0, 0, 0, ...ascii('MotionPhoto_Data'), ...ascii('SEFT')];
  const clean = new Uint8Array([...jpg, ...mp4, ...sef]);
  const acc = A.accountedRanges(clean);
  ok('accounted: Samsung Motion Photo trailer is structure', acc.logicalEnd === clean.length, JSON.stringify(acc));
  const cleanA = await SA.structureAudit(clean);
  const dirty = await SA.structureAudit(new Uint8Array([...jpg, ...mp4, ...ZIPB, ...sef]));
  ok('audit: clean Samsung Motion Photo passes', cleanA.findings.length === 0, JSON.stringify(cleanA.findings));
  ok('audit: ZIP after the MP4 boxes of a Motion Photo is a Hit', dirty.findings.some((f) => VD.levelOfEvidence(f) === 'hit' && /ZIP/.test(f.text)), JSON.stringify(dirty.findings));
}

// --- Whole-file scan: right channel only, bit plane 1, SSTV VIS, FSK
const stereoWav = (frames, fill) => {
  const out = new Uint8Array(44 + frames * 4); const v = new DataView(out.buffer);
  const w4 = (o, t) => [...t].forEach((c, i) => { out[o + i] = c.charCodeAt(0); });
  w4(0, 'RIFF'); v.setUint32(4, 36 + frames * 4, true); w4(8, 'WAVE'); w4(12, 'fmt '); v.setUint32(16, 16, true); v.setUint16(20, 1, true); v.setUint16(22, 2, true); v.setUint32(24, 44100, true); v.setUint32(28, 176400, true); v.setUint16(32, 4, true); v.setUint16(34, 16, true); w4(36, 'data'); v.setUint32(40, frames * 4, true);
  let x = 5; for (let i = 0; i < frames * 2; i++) { x = (x * 1103515245 + 12345) >>> 0; v.setInt16(44 + i * 2, ((x >>> 16) & 63) - 32, true); }
  if (fill) fill(v);
  return out;
};
{
  const frames = 44100 * 20;
  const put = (v, msg, start, chan, bit) => { let f = start; for (const c of new TextEncoder().encode(msg)) for (let k = 7; k >= 0; k--) { const o = 44 + 4 * f++ + 2 * chan; const s0 = v.getInt16(o, true); v.setInt16(o, (s0 & ~(1 << bit)) | (((c >> k) & 1) << bit), true); } };
  const wav = stereoWav(frames, (v) => { put(v, 'FLAG{right_only} the quick brown fox jumps over the lazy dog', 44100 * 12, 1, 0); put(v, 'FLAG{plane_one} the quick brown fox jumps over the lazy dog', 44100 * 16, 0, 1); });
  const r = AS.wholeAudioScan(wav);
  const right = r.lsb.find((h) => /right_only/.test(h.text)), p1 = r.lsb.find((h) => /plane_one/.test(h.text));
  ok('whole-file scan: text in the right channel only, starting at the flag', right && right.stream === 'channel 2' && right.text.startsWith('FLAG{') && Math.abs(right.sec - 12) < 0.1, JSON.stringify(r.lsb).slice(0, 300));
  ok('whole-file scan: text in bit plane 1', p1 && p1.plane === 1 && Math.abs(p1.sec - 16) < 0.1, JSON.stringify(r.lsb).slice(0, 300));
}
{
  // SSTV VIS for Martin M1 (44) at 6 s, written into both channels
  const tones = [[1900, 300], [1200, 10], [1900, 300], [1200, 30]];
  const code = 44; let par = 0; for (let k = 0; k < 7; k++) { const b = (code >> k) & 1; par ^= b; tones.push([b ? 1100 : 1300, 30]); }
  tones.push([par ? 1100 : 1300, 30], [1200, 30], [1500, 400]);
  const wav = stereoWav(44100 * 12, (v) => { let f = 44100 * 6, ph = 0; for (const [hz, ms] of tones) for (let i = 0; i < Math.round(44100 * ms / 1000); i++, f++) { ph += 2 * Math.PI * hz / 44100; const s0 = Math.round(Math.sin(ph) * 12000); v.setInt16(44 + 4 * f, s0, true); v.setInt16(46 + 4 * f, s0, true); } });
  const r = AS.wholeAudioScan(wav);
  ok('whole-file scan: SSTV VIS header with its time', r.sstv.some((x) => x.vis === 44 && Math.abs(x.sec - 6) < 0.1), JSON.stringify(r.sstv));
}
{
  const fsk = MO.encodeFskUart(Array.from(new TextEncoder().encode('  HELLO FROM THE MODEM, the quick brown fox jumps over the lazy dog  ')), 44100, { mark: 1200, space: 2200, baud: 300 });
  const wav = stereoWav(44100 * 16, (v) => { const f0 = 44100 * 9; for (let i = 0; i < fsk.length; i++) v.setInt16(44 + 4 * (f0 + i) + 2, Math.round(fsk[i] * 16000), true); });
  const r = AS.wholeAudioScan(wav);
  ok('whole-file scan: FSK modem text in one channel', r.fsk.some((x) => /quick brown fox/.test(x.text) && /channel 2/.test(x.where)), JSON.stringify(r.fsk));
  const clean = AS.wholeAudioScan(stereoWav(44100 * 16));
  ok('whole-file scan: noise gives nothing', !clean.lsb.length && !clean.fsk.length && !clean.sstv.length && !clean.morse.length && !clean.dtmf.length, JSON.stringify(clean).slice(0, 300));
}


// --- DCT / DWT version 2: clip-aware tiles; version 1 images still extract
{
  const W = 256, H = 256, data = new Uint8ClampedArray(W * H * 4); let x = 9;
  for (let y = 0; y < H; y++) for (let i = 0; i < W; i++) { x = (x * 1103515245 + 12345) >>> 0; const v = i < 96 ? 255 : i < 128 ? 250 + ((x >>> 16) % 6) : 60 + ((i + y) % 120) + ((x >>> 16) % 9); const o = (y * W + i) * 4; data[o] = data[o + 1] = data[o + 2] = Math.min(255, v); data[o + 3] = 255; }
  const img = { data, width: W, height: H };
  const msg = 'Zażółć gęślą jaźń \u{1F511} ' + 'The quick brown fox. '.repeat(40);
  for (const [name, M, emb, legacy] of [['dct', DCT, DCT.dctEmbed, DCT.dctEmbedLegacy], ['dwt', DWT, DWT.dwtEmbed, DWT.dwtEmbedLegacy]]) {
    const ext = name === 'dct' ? M.dctExtract : M.dwtExtract;
    const v2 = emb(img, msg, { channel: 1, quantStep: 16, levels: 2 });
    ok(`${name} v2: round trip on an image with saturated areas`, ext({ data: v2, width: W, height: H }, { channel: 1, quantStep: 16, levels: 2 }) === msg);
    let leg = null; try { leg = legacy(img, 'old format secret', { channel: 1, quantStep: 16, levels: 2 }); } catch (e) { leg = null; }
    // Version 1 images: extraction falls back to the old reader (on a clip-free copy so v1 itself works).
    const flat = new Uint8ClampedArray(data); for (let i = 0; i < flat.length; i++) if ((i & 3) !== 3) flat[i] = 40 + Math.round(flat[i] * 175 / 255);
    const v1 = legacy({ data: flat, width: W, height: H }, 'old format secret', { channel: 1, quantStep: 16, levels: 2 });
    ok(`${name}: version 1 image still extracts`, ext({ data: v1, width: W, height: H }, { channel: 1, quantStep: 16, levels: 2 }) === 'old format secret');
    void leg;
  }
  const car = M.encodeImageCarrier(W, H, data);
  for (const t of ['dct', 'dwt']) {
    const v = K.verifiedCapacity(car, t, '');
    ok(`${t} v2: verified capacity is at least 80% of the usable tiles' nominal`, v.verified >= 0.8 * ((t === 'dct' ? DCT.dctCapacityBytes(img) : DWT.dwtCapacityBytes(img)) - K.FRAME_OVERHEAD), JSON.stringify(v));
  }
}


// --- Adjacency HCF-COM (+-1 embedding)
{
  const W = 256, H = 256, d = new Uint8ClampedArray(W * H * 4); let x = 3;
  for (let y = 0; y < H; y++) for (let i = 0; i < W; i++) { const v = 128 + 90 * Math.sin(i / 23) * Math.cos(y / 31); const o = (y * W + i) * 4; d[o] = Math.round(v); d[o + 1] = Math.round(v * 0.8 + 30 + Math.sin(i / 7) * 10); d[o + 2] = Math.round(200 - v * 0.5); d[o + 3] = 255; }
  const s2 = new Uint8ClampedArray(d); for (let i = 0; i < s2.length; i++) { if ((i & 3) === 3) continue; x = (x * 1103515245 + 12345) >>> 0; if ((x >>> 31) !== (s2[i] & 1)) s2[i] += ((x >>> 30) & 1) ? 1 : -1; }
  const c = HC.hcfAdjacency({ width: W, height: H, data: d }), st = HC.hcfAdjacency({ width: W, height: H, data: s2 });
  ok('hcf: clean smooth image above the threshold, +-1 lowers the ratio', c.applicable && !c.below && st.ratio < c.ratio - 0.05, JSON.stringify({ c: c.ratio, s: st.ratio }));
  const pal = new Uint8ClampedArray(W * H * 4); for (let i = 0; i < W * H; i++) { pal[i * 4] = (i % 7) * 30; pal[i * 4 + 3] = 255; }
  ok('hcf: palette-like image is not applicable', !HC.hcfAdjacency({ width: W, height: H, data: pal }).applicable);
}


// --- Whole-file scan: 0.6 s Bell-202 AFSK burst next to other tones; LSB text starts at the flag
{
  const afsk = []; const bits = []; for (let r = 0; r < 3; r++) for (const c of new TextEncoder().encode('FLAG{short_afsk_burst}')) { bits.push(0); for (let i = 0; i < 8; i++) bits.push((c >> i) & 1); bits.push(1); }
  const all = [...new Array(60).fill(1), ...bits, ...new Array(30).fill(1)]; let ph = 0; const spb = 44100 / 1200;
  all.forEach((b, i) => { const n = Math.round((i + 1) * spb) - Math.round(i * spb); for (let k = 0; k < n; k++) { ph += 2 * Math.PI * (b ? 1200 : 2200) / 44100; afsk.push(Math.sin(ph) * 0.4); } });
  const wav = stereoWav(44100 * 20, (v) => {
    const f0 = 44100 * 11; for (let i = 0; i < afsk.length; i++) for (let c = 0; c < 2; c++) v.setInt16(44 + 4 * (f0 + i) + 2 * c, Math.round(afsk[i] * 30000), true);
    // a steady 700 Hz tone before it, so the burst shares its window with another signal
    for (let i = 0; i < 44100 * 4; i++) for (let c = 0; c < 2; c++) v.setInt16(44 + 4 * (44100 * 6 + i) + 2 * c, Math.round(Math.sin(i * 2 * Math.PI * 700 / 44100) * 12000), true);
  });
  const r = AS.wholeAudioScan(wav);
  ok('whole-file scan: 0.6 s Bell-202 burst decoded', r.fsk.some((x) => /FLAG\{short_afsk_burst\}/.test(x.text) && Math.abs(x.sec - 11) < 1), JSON.stringify(r.fsk));
}


// --- DCT / DWT version 3: luminance, grey stays grey, version 2 still extracts, quality at the recommended fill
{
  const W = 128, H = 128, g = new Uint8ClampedArray(W * H * 4), c = new Uint8ClampedArray(W * H * 4); let x = 5;
  for (let i = 0; i < W * H; i++) { x = (x * 1103515245 + 12345) >>> 0; const v = 60 + ((i % W) + (i / W | 0)) % 120 + ((x >>> 16) % 5); g[i * 4] = g[i * 4 + 1] = g[i * 4 + 2] = v; g[i * 4 + 3] = 255; c[i * 4] = Math.min(255, v + 120); c[i * 4 + 1] = v; c[i * 4 + 2] = 255 - v; c[i * 4 + 3] = 255; }
  for (const [name, emb, ext, v2] of [['dct', DCT.dctEmbed, DCT.dctExtract, DCT.dctEmbedV2], ['dwt', DWT.dwtEmbed, DWT.dwtExtract, DWT.dwtEmbedV2]]) {
    const out = emb({ data: g, width: W, height: H }, 'grey secret '.repeat(30));
    let grey = true; for (let i = 0; i < W * H; i++) if (out[i * 4] !== out[i * 4 + 1] || out[i * 4 + 1] !== out[i * 4 + 2]) { grey = false; break; }
    ok(`${name} v3: grey carrier stays grey and extracts`, grey && ext({ data: out, width: W, height: H }) === 'grey secret '.repeat(30));
    const oc = emb({ data: c, width: W, height: H }, 'colour secret with saturated red');
    ok(`${name} v3: saturated colour carrier extracts`, ext({ data: oc, width: W, height: H }) === 'colour secret with saturated red');
    const o2 = v2({ data: g, width: W, height: H }, 'version two secret', { channel: 1, quantStep: 16 });
    ok(`${name}: version 2 image still extracts`, ext({ data: o2, width: W, height: H }) === 'version two secret');
  }
  const car = M.encodeImageCarrier(W, H, c);
  const v = K.verifiedCapacity(car, 'dct', '');
  ok('verified capacity: recommended fill keeps SSIM >= 0.95', v.recommended > 0 && v.quality && v.quality.ssim >= 0.95, JSON.stringify(v));
  const job = K.embedImageJob(car, K.framePayload('worker embed'), 'dct', '');
  ok('embed job: PNG read back, quality measured', job.ok && job.quality.ssim > 0.9 && job.png[0] === 0x89);
}

// --- Structure checks: RIFF chunk walk, ID3 padding, FLAC seek table, ZIP packages, alpha 0, private total
{
  const le32 = (n) => [n & 255, (n >> 8) & 255, (n >> 16) & 255, (n >>> 24) & 255];
  const riff = (chunks) => { const body = [...ascii('WAVE'), ...chunks]; return new Uint8Array([...ascii('RIFF'), ...le32(body.length), ...body]); };
  const ck = (id, d) => [...ascii(id), ...le32(d.length), ...d, ...(d.length & 1 ? [0] : [])];
  const fmt = ck('fmt ', [1, 0, 1, 0, 0x44, 0xac, 0, 0, 0x88, 0x58, 1, 0, 2, 0, 16, 0]), data = ck('data', new Array(400).fill(0));
  ok('riff: clean WAV passes', SC.riffCheck(riff([...fmt, ...data])).length === 0);
  ok('riff: oversized fact chunk is reported', SC.riffCheck(riff([...fmt, ...ck('fact', [...le32(200), ...ascii('ab'.repeat(300))]), ...data])).length === 1);
  let r = 3; const junk = Array.from({ length: 500 }, () => { r = (r * 1103515245 + 12345) >>> 0; return (r >>> 24) | 0x80; });
  ok('riff: bytes between chunks are reported', SC.riffCheck(riff([...fmt, ...data, ...junk])).some((f) => /not a chunk/.test(f.text)));
  const tag = (pad) => { const body = [...ascii('TIT2'), 0, 0, 0, 5, 0, 0, 0, ...ascii('Memo'), ...pad]; const n = body.length; return new Uint8Array([...ascii('ID3'), 3, 0, 0, (n >> 21) & 127, (n >> 14) & 127, (n >> 7) & 127, n & 127, ...body]); };
  ok('id3: zero padding passes', SC.id3PaddingCheck(tag(new Array(100).fill(0))).length === 0);
  ok('id3: text in the padding is reported', SC.id3PaddingCheck(tag([0, ...ascii('meet at the north gate at three')])).length === 1);
  // ZIP: one stored entry, then the same with an archive comment and an undeclared part
  const crc = K.crc32;
  const zip = (entries, comment = []) => { const out = [], cd = []; for (const [name, d] of entries) { const off = out.length; const nb = ascii(name), c32 = crc(new Uint8Array(d)); const loc = [0x50, 0x4b, 3, 4, 20, 0, 0, 0, 0, 0, 0, 0, 0, 0, ...le32(c32), ...le32(d.length), ...le32(d.length), nb.length, 0, 0, 0, ...nb, ...d]; out.push(...loc); cd.push(0x50, 0x4b, 1, 2, 20, 0, 20, 0, 0, 0, 0, 0, 0, 0, 0, 0, ...le32(c32), ...le32(d.length), ...le32(d.length), nb.length, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, ...le32(off), ...nb); } const cdo = out.length; out.push(...cd, 0x50, 0x4b, 5, 6, 0, 0, 0, 0, entries.length, 0, entries.length, 0, ...le32(cd.length), ...le32(cdo), comment.length, 0, ...comment); return new Uint8Array(out); };
  const ct = ascii('<Types><Default Extension="xml" ContentType="application/xml"/><Override PartName="/word/document.xml" ContentType="x"/></Types>');
  const base = [['[Content_Types].xml', ct], ['word/document.xml', ascii('<w:document/>')]];
  ok('zip: clean package passes', SC.zipCheck(zip(base)).length === 0, JSON.stringify(SC.zipCheck(zip(base))));
  ok('zip: archive comment is reported', SC.zipCheck(zip(base, ascii('deadbeef'.repeat(20)))).some((f) => /archive comment/.test(f.text)));
  ok('zip: part not declared by [Content_Types].xml is reported', SC.zipCheck(zip([...base, ['customXml/item9.bin', junk]])).some((f) => /not declared/.test(f.text)));
  // alpha 0
  const W = 64, H = 64, a = new Uint8ClampedArray(W * H * 4); for (let i = 0; i < W * H; i++) { a[i * 4 + 3] = i < 2048 ? 0 : 255; a[i * 4] = a[i * 4 + 1] = a[i * 4 + 2] = 200; }
  ok('alpha 0: matte colour under transparency passes', !SC.alphaZeroCheck({ width: W, height: H, data: a }).suspicious);
  for (let i = 0; i < 2048 * 4; i++) if ((i & 3) !== 3) { r = (r * 1103515245 + 12345) >>> 0; a[i] = r >>> 24; }
  ok('alpha 0: random colour under transparency is Worth a look', SC.alphaZeroCheck({ width: W, height: H, data: a }).suspicious);
}


// --- Verdict policy: Hits only through verdict.js (no analyser picks a level or score itself)
{
  const fs = await import('fs');
  const files = [...fs.readdirSync('src/lib/stegformats').map((f) => `src/lib/stegformats/${f}`), ...fs.readdirSync('src/components').filter((f) => /^(Stego|MediaSteganography)/.test(f)).map((f) => `src/components/${f}`)].filter((f) => /\.(js|jsx)$/.test(f) && !/verdict\.js$/.test(f));
  const bad = [];
  for (const f of files) { const src = fs.readFileSync(f, 'utf8'); if (/['"]hit['"]/.test(src)) bad.push(`${f}: 'hit' literal`); if (/level:\s*['"](hit|worth)['"]/.test(src)) bad.push(`${f}: level literal`); }
  const reg = fs.readFileSync('src/components/StegoRegistry.js', 'utf8');
  if (/\bscore:\s*[\d(]/.test(reg.replace(/\.\.\.x, score/g, ''))) bad.push('StegoRegistry.js: a summarize sets a score');
  ok('verdict policy: no Hit / score outside verdict.js', !bad.length, bad.join('; '));
  ok('verdict: mapping table', VD.verdictOf([VD.ev('structure-note', 'x')]).level === 'info' && VD.verdictOf([VD.ev('failed-plausibility')]).level === 'worth' && VD.verdictOf([VD.ev('validated-payload')]).level === 'hit'
    && VD.verdictOf([VD.ev('statistic', '', { above: false })]).level === 'info' && VD.verdictOf([VD.ev('undeclared-bytes', '', { size: 143, entropy: 4 })]).level === 'info' && VD.verdictOf([VD.ev('undeclared-bytes', '', { size: 5000, entropy: 7.9 })]).level === 'worth');
  ok('validatePayload: a signature alone is not a payload', !S.validatePayload('ZIP', new Uint8Array([0x50, 0x4b, 3, 4, 20, 0, 0, 0, 8, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 4, 0, 0, 0, 97, 98, 99, 100, 1, 2, 3])).ok && !S.validateText('$').ok && S.validateText('FLAG{x_y_z}').ok);
}


// --- Fixtures: images written by earlier embedder versions (v2 green channel, v3 luminance with markers) still extract
{
  const fs = await import('fs');
  const PD = await server.ssrLoadModule('./src/lib/stegpixel/imageDecode.js');
  for (const n of ['dct_v2', 'dwt_v2', 'dct_v3', 'dwt_v3']) {
    const im = PD.decodeImageBytes(new Uint8Array(fs.readFileSync(`tests/fixtures/steg_${n}.png`))); const r0 = PD.toRGBA(im);
    const car = M.encodeImageCarrier(im.width, im.height, r0.data || r0);
    const out = M.stegExtractImage(car, n.slice(0, 3), '');
    const u = K.unframePayload(out);
    ok(`fixture ${n}: extracts with the current extractor`, u.ok && u.payload === 'Fixture secret for version tests - zażółć', out.slice(0, 60));
  }
}


// --- Round 7: language-independent LSB text, short flags at the stream start, format accounting
{
  ok('validateText: Finnish text is text', S.validateText('Avain on piilotettu vanhan tammen alle, kaivakaa kaksi metriä pohjoiseen').ok);
  ok('validateText: short flag at the start of a stream', S.validateText('f{x1}', { atStart: true }).ok && S.validateText('CTF{k}', { atStart: true }).ok && !S.validateText('f{x1}').ok);
  ok('validateText: random printable junk is not text', !S.validateText('k#9!zQ@p0&Lr*2vB^mX7(dW%3sT').ok);
  // ICO with one PNG entry: the PNG is declared
  const png = new Uint8Array([0x89, 0x50, 0x4e, 0x47, 13, 10, 26, 10, ...new Array(40).fill(0)]);
  const ico = new Uint8Array([0, 0, 1, 0, 1, 0, 16, 16, 0, 0, 1, 0, 32, 0, png.length, 0, 0, 0, 22, 0, 0, 0, ...png]);
  ok('accounted: ICO image entry', /ICO image entry/.test(A.accountedRole(A.accountedRanges(ico), 22, 8, 'PNG') || ''));
}


// --- JPEG quality estimate: standard libjpeg tables are exact, a custom table is approximate
{
  const fs = await import('fs');
  const JI = await server.ssrLoadModule('./src/lib/stegjpeg/jpegInspect.js');
  for (const q of [50, 75, 90, 95]) {
    const s = JI.inspectJpegStruct(new Uint8Array(fs.readFileSync(`tests/fixtures/qtable_std_q${q}.jpg`)));
    const t = s.quantTables;
    ok(`jpeg quality: standard q${q} tables are exact`, t.length >= 2 && t.every((x) => x.estimatedQuality === q && x.qualityApproximate === false && x.standardTable), JSON.stringify(t.map((x) => [x.id, x.estimatedQuality, x.qualityApproximate, x.standardTable])));
  }
  const c = JI.inspectJpegStruct(new Uint8Array(fs.readFileSync('tests/fixtures/qtable_custom.jpg')));
  ok('jpeg quality: custom table is approximate (luminance table 0 custom; chroma left standard by the encoder)', c.quantTables[0].qualityApproximate === true && !c.quantTables[0].standardTable && c.quantTables[1].qualityApproximate === false, JSON.stringify(c.quantTables.map((x) => [x.estimatedQuality, x.qualityApproximate])));
}

console.log(`\n${'='.repeat(50)}`);
console.log(`stegView: ${pass} passed, ${fail} failed`);
await server.close();
process.exit(fail ? 1 : 0);
