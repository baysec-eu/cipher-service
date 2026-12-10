// Writes the cross-version fixtures of the coded / robust techniques (version 1 headers):
//   tests/fixtures/steg_stc_adaptive_v1.png  (password "fixture-pw")
//   tests/fixtures/steg_jpeg_stc_v1.jpg      (password "fixture-pw"; carrier: progressive JPEG made by cjpeg)
//   tests/fixtures/steg_robust_v1.png        (no password: public key)
// Run once: node scripts/makeCodedFixtures.mjs  (needs cjpeg on PATH for the JPEG carrier)
import { writeFileSync, readFileSync } from 'fs';
import { execFileSync } from 'child_process';
import { stcSpatialEmbed } from '../src/lib/steganography/stcSpatial.js';
import { robustEmbed } from '../src/lib/steganography/robustJpeg.js';
import { jpegStcEmbed } from '../src/lib/steganography/stcJpeg.js';
import { encodePngSmart } from '../src/lib/stegformats/pngWrite.js';
import { framePayload } from '../src/lib/stegformats/capacity.js';
const F = new URL('../tests/fixtures/', import.meta.url).pathname;
function texture(w, h, seed, grey = false) {
  const d = new Uint8ClampedArray(w * h * 4); let s = seed;
  const r = () => { s = (s * 1664525 + 1013904223) >>> 0; return s / 4294967296; };
  for (let y = 0; y < h; y++) for (let x = 0; x < w; x++) {
    const o = (y * w + x) * 4, base = 110 + 60 * Math.sin(x / 9) * Math.cos(y / 13) + 30 * (r() - 0.5);
    d[o] = base + 20 * Math.sin(y / 5); d[o + 1] = grey ? d[o] : base; d[o + 2] = grey ? d[o] : base - 25 * Math.cos(x / 7); d[o + 3] = 255;
  }
  return { data: d, width: w, height: h };
}
export const FIXTURE_TEXT = 'Cipher coded fixture v1 - Zażółć gęślą jaźń';
const img = texture(128, 96, 7);
writeFileSync(F + 'steg_stc_adaptive_v1.png', encodePngSmart(128, 96, stcSpatialEmbed(img, framePayload(FIXTURE_TEXT), { password: 'fixture-pw' })).png);
const big = texture(512, 384, 11);
writeFileSync(F + 'steg_robust_v1.png', encodePngSmart(512, 384, robustEmbed(big, framePayload('robust v1'))).png);
// progressive JPEG carrier from a PPM via cjpeg (an independent encoder)
const j = texture(256, 192, 5), ppm = new Uint8Array(15 + 256 * 192 * 3); ppm.set(new TextEncoder().encode('P6\n256 192\n255\n'));
for (let i = 0; i < 256 * 192; i++) { ppm[15 + i * 3] = j.data[i * 4]; ppm[16 + i * 3] = j.data[i * 4 + 1]; ppm[17 + i * 3] = j.data[i * 4 + 2]; }
const cover = new Uint8Array(execFileSync('cjpeg', ['-quality', '85', '-progressive'], { input: Buffer.from(ppm) }));
writeFileSync(F + 'coded_cover_progressive.jpg', cover);
writeFileSync(F + 'steg_jpeg_stc_v1.jpg', jpegStcEmbed(cover, framePayload(FIXTURE_TEXT), { password: 'fixture-pw' }).jpeg);
console.log('fixtures written');
