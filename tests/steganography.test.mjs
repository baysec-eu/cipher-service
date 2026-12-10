// Steganography correctness test: round-trips every technique through BOTH the
// direct library functions AND applyOperation (named params + defaults), at the
// pixel/sample-buffer level (no browser canvas). Run: node tests/steganography.test.mjs
import { createServer } from 'vite';
import { webcrypto } from 'crypto';

// Polyfill browser APIs (same pattern as test-operations.mjs)
Object.defineProperty(globalThis, 'crypto', { value: webcrypto, writable: true, configurable: true });
globalThis.window = { crypto: webcrypto };
globalThis.btoa = (s) => Buffer.from(s, 'binary').toString('base64');
globalThis.atob = (s) => Buffer.from(s, 'base64').toString('binary');

const server = await createServer({ server: { middlewareMode: true } });
const { applyOperation } = await server.ssrLoadModule('./src/lib/index.js');
const steg = await server.ssrLoadModule('./src/lib/steganography.js');
const audio = await server.ssrLoadModule('./src/lib/steganography/audioSteganography.js');
const media = await server.ssrLoadModule('./src/lib/steganography/mediaOps.js');

let pass = 0, fail = 0;
function ok(name, cond, detail = '') {
  if (cond) { pass++; console.log(`PASS  ${name}`); }
  else { fail++; console.log(`FAIL  ${name}${detail ? '  ' + detail : ''}`); }
}
function eq(name, got, want) {
  ok(name, got === want, got === want ? '' : `\n   want=${JSON.stringify(want)}\n   got =${JSON.stringify(String(got)).slice(0, 200)}`);
}

// ---- synthetic carriers (pixel / sample buffers, no canvas) ----
function img(w, h, seed = 42) {
  const data = new Uint8ClampedArray(w * h * 4);
  let s = seed >>> 0;
  const rnd = () => { s = (s * 1664525 + 1013904223) >>> 0; return s / 4294967296; };
  for (let i = 0; i < w * h; i++) {
    data[i * 4] = Math.floor(60 + rnd() * 140);
    data[i * 4 + 1] = Math.floor(60 + rnd() * 140);
    data[i * 4 + 2] = Math.floor(60 + rnd() * 140);
    data[i * 4 + 3] = 255;
  }
  return { data, width: w, height: h };
}

const MESSAGES = {
  ascii: 'Baysec cipher-service steganography',
  unicode: 'tajne éñü 你好 مرحبا \u{1F512}',
  short: 'hi',
  long: 'A'.repeat(300)
};

// ===========================================================================
// 1) DIRECT LIBRARY round-trips (ImageData-like {data,width,height})
// ===========================================================================
const directImage = [
  ['lsb', steg.lsbEmbed, steg.lsbExtract, {}, img(64, 64)],
  ['lsb_enhanced', steg.lsbEnhancedEmbed, steg.lsbEnhancedExtract, { password: 'pw' }, img(64, 64)],
  ['lsb_enhanced(adaptive)', steg.lsbEnhancedEmbed, steg.lsbEnhancedExtract, { password: 'pw', useAdaptiveEmbedding: true }, img(64, 64)],
  ['pvd', steg.pvrEmbed, steg.pvrExtract, {}, img(64, 64)],
  ['adaptive', steg.adaptiveEmbed, steg.adaptiveExtract, {}, img(64, 64)],
  ['dct', steg.dctEmbed, steg.dctExtract, { quantStep: 16 }, img(64, 64)],
  ['dwt', steg.dwtEmbed, steg.dwtExtract, { quantStep: 16 }, img(64, 64)]
];

for (const [name, embed, extract, opts, carrier] of directImage) {
  for (const [mk, msg] of Object.entries(MESSAGES)) {
    // keep "long" within capacity for the lower-capacity techniques
    if (mk === 'long' && /pvd|dct|dwt|adaptive/.test(name)) continue;
    try {
      const mod = embed({ data: new Uint8ClampedArray(carrier.data), width: carrier.width, height: carrier.height }, msg, opts);
      const out = extract({ data: mod, width: carrier.width, height: carrier.height }, opts);
      eq(`direct ${name} [${mk}]`, out, msg);
    } catch (e) { fail++; console.log(`FAIL  direct ${name} [${mk}] threw: ${e.message}`); }
  }
}

// spread spectrum (non-blind) direct
try {
  const base = img(128, 128, 7);
  for (const [mk, msg] of Object.entries(MESSAGES)) {
    if (mk === 'long') continue; // 3x ECC + 31-chip spreading exceeds this carrier's capacity
    const mod = steg.spreadSpectrumEmbed({ data: new Uint8ClampedArray(base.data), width: 128, height: 128 }, msg, { password: 'ss' });
    const out = steg.spreadSpectrumExtract({ data: mod, width: 128, height: 128 }, { data: base.data, width: 128, height: 128 }, { password: 'ss' });
    eq(`direct spread_spectrum [${mk}]`, out, msg);
  }
  // negative: missing original must throw clearly
  let threw = false;
  try { steg.spreadSpectrumExtract({ data: base.data, width: 128, height: 128 }, null, { password: 'ss' }); } catch { threw = true; }
  ok('direct spread_spectrum requires original (throws)', threw);
} catch (e) { fail++; console.log(`FAIL  direct spread_spectrum threw: ${e.message}`); }

// audio direct (16-bit WAV ArrayBuffer)
function wav(numSamples, seed = 3, numChannels = 1) {
  const bps = 2, dataSize = numSamples * numChannels * bps;
  const buf = new ArrayBuffer(44 + dataSize); const v = new DataView(buf); const u = new Uint8Array(buf);
  u.set([0x52, 0x49, 0x46, 0x46], 0); v.setUint32(4, 44 + dataSize - 8, true); u.set([0x57, 0x41, 0x56, 0x45], 8);
  u.set([0x66, 0x6D, 0x74, 0x20], 12); v.setUint32(16, 16, true); v.setUint16(20, 1, true); v.setUint16(22, numChannels, true);
  v.setUint32(24, 8000, true); v.setUint32(28, 8000 * numChannels * bps, true); v.setUint16(32, numChannels * bps, true); v.setUint16(34, 16, true);
  u.set([0x64, 0x61, 0x74, 0x61], 36); v.setUint32(40, dataSize, true);
  let s = seed >>> 0; const rnd = () => { s = (s * 1664525 + 1013904223) >>> 0; return s / 4294967296; };
  let off = 44; for (let i = 0; i < numSamples * numChannels; i++) { v.setInt16(off, Math.floor((rnd() - 0.5) * 20000), true); off += 2; }
  return buf;
}
for (const [mk, msg] of Object.entries(MESSAGES)) {
  try {
    const mod = audio.audioLSBEmbed(wav(6000), msg, {});
    eq(`direct audio_lsb [${mk}]`, audio.audioLSBExtract(mod, {}), msg);
  } catch (e) { fail++; console.log(`FAIL  direct audio_lsb [${mk}] threw: ${e.message}`); }
}
// audio lsbDepth=3 alignment + stereo
try { const mod = audio.audioLSBEmbed(wav(6000), MESSAGES.ascii, { lsbDepth: 3 }); eq('direct audio_lsb depth=3', audio.audioLSBExtract(mod, { lsbDepth: 3 }), MESSAGES.ascii); } catch (e) { fail++; console.log('FAIL audio depth3 ' + e.message); }
try { const mod = audio.audioLSBEmbed(wav(6000, 9, 2), MESSAGES.ascii, { channel: -1 }); eq('direct audio_lsb stereo', audio.audioLSBExtract(mod, { channel: -1 }), MESSAGES.ascii); } catch (e) { fail++; console.log('FAIL audio stereo ' + e.message); }

// ===========================================================================
// 2) applyOperation round-trips (named params, as the UI dispatches)
// ===========================================================================
const imgCarrier = media.makeSyntheticImageCarrier(96, 96, 123);
const bigCarrier = media.makeSyntheticImageCarrier(128, 128, 55);

async function opRoundTrip(name, technique, msg, { password = '', carrier = imgCarrier, useOriginal = false } = {}) {
  try {
    const stego = await applyOperation('steg_embed', carrier, { stegMessage: msg, stegTechnique: technique, stegPassword: password });
    ok(`op steg_embed ${technique} returns string`, typeof stego === 'string' && stego.startsWith('SIMG1:'));
    const params = { stegTechnique: technique, stegPassword: password };
    if (useOriginal) params.stegOriginal = carrier;
    const out = await applyOperation('steg_extract', stego, params);
    eq(`op ${name}`, out, msg);
  } catch (e) { fail++; console.log(`FAIL  op ${name} threw: ${e.message}`); }
}

await opRoundTrip('lsb', 'lsb', MESSAGES.ascii);
await opRoundTrip('lsb_enhanced', 'lsb_enhanced', MESSAGES.unicode, { password: 'hunter2' });
await opRoundTrip('pvd', 'pvd', MESSAGES.short);
await opRoundTrip('adaptive', 'adaptive', MESSAGES.ascii);
await opRoundTrip('dct', 'dct', MESSAGES.ascii);
await opRoundTrip('dwt', 'dwt', MESSAGES.ascii, { carrier: media.makeSyntheticImageCarrier(64, 64, 77) });
await opRoundTrip('spread_spectrum', 'spread_spectrum', MESSAGES.short, { password: 'ss', carrier: bigCarrier, useOriginal: true });

// Defaults: omit stegTechnique entirely (should default to lsb on both sides)
try {
  const stego = await applyOperation('steg_embed', imgCarrier, { stegMessage: MESSAGES.ascii });
  const out = await applyOperation('steg_extract', stego, {});
  eq('op default-technique (lsb)', out, MESSAGES.ascii);
} catch (e) { fail++; console.log('FAIL op default-technique threw: ' + e.message); }

// Empty message: hiding nothing is a degenerate case, must be rejected clearly
try {
  let threw = false;
  try { await applyOperation('steg_embed', imgCarrier, { stegMessage: '', stegTechnique: 'lsb' }); } catch { threw = true; }
  ok('op steg_embed rejects empty message', threw);
} catch (e) { fail++; console.log('FAIL op empty-message threw unexpectedly: ' + e.message); }

// analyze capacity
try {
  const rep = await applyOperation('steg_analyze_capacity', imgCarrier, { stegTechnique: 'lsb' });
  ok('op steg_analyze_capacity returns report', typeof rep === 'string' && /Max payload: \d+ bytes/.test(rep), rep);
} catch (e) { fail++; console.log('FAIL op analyze threw: ' + e.message); }

// audio via applyOperation
try {
  const ac = media.makeSyntheticAudioCarrier(6000);
  const stego = await applyOperation('steg_audio_embed', ac, { stegMessage: MESSAGES.unicode });
  ok('op steg_audio_embed returns string', typeof stego === 'string' && stego.startsWith('SWAV1:'));
  const out = await applyOperation('steg_audio_extract', stego, {});
  eq('op audio round-trip', out, MESSAGES.unicode);
} catch (e) { fail++; console.log('FAIL op audio threw: ' + e.message); }

// ===========================================================================
// 3) Negative cases
// ===========================================================================
try {
  const stego = await applyOperation('steg_embed', imgCarrier, { stegMessage: MESSAGES.ascii, stegTechnique: 'lsb_enhanced', stegPassword: 'right' });
  let recovered = null;
  try { recovered = await applyOperation('steg_extract', stego, { stegTechnique: 'lsb_enhanced', stegPassword: 'wrong' }); } catch { recovered = '<<throw>>'; }
  ok('op lsb_enhanced wrong password does not recover plaintext', recovered !== MESSAGES.ascii);
} catch (e) { fail++; console.log('FAIL op negative-pw threw: ' + e.message); }

try {
  let threw = false;
  try { await applyOperation('steg_extract', 'not a carrier', { stegTechnique: 'lsb' }); } catch { threw = true; }
  ok('op steg_extract rejects non-carrier input', threw);
} catch (e) { fail++; console.log('FAIL op non-carrier threw unexpectedly: ' + e.message); }

console.log(`\n${'='.repeat(50)}`);
console.log(`Steganography: ${pass} passed, ${fail} failed`);
await server.close();
process.exit(fail ? 1 : 0);
