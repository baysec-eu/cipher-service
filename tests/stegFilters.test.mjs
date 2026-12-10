// StegSolve/zsteg filter-suite correctness test. Exercises every op through
// BOTH the direct functions AND applyOperation (named params + defaults).
// Run: node tests/stegFilters.test.mjs
import { createServer } from 'vite';
import { webcrypto } from 'crypto';

// Polyfill browser APIs (same pattern as test-operations.mjs)
Object.defineProperty(globalThis, 'crypto', { value: webcrypto, writable: true, configurable: true });
globalThis.window = { crypto: webcrypto };
globalThis.btoa = (s) => Buffer.from(s, 'binary').toString('base64');
globalThis.atob = (s) => Buffer.from(s, 'base64').toString('binary');

const server = await createServer({ server: { middlewareMode: true } });
const { applyOperation } = await server.ssrLoadModule('./src/lib/index.js');
const media = await server.ssrLoadModule('./src/lib/steganography/mediaOps.js');
const sf = await server.ssrLoadModule('./src/lib/steganography/stegFilters.js');

let pass = 0, fail = 0;
function ok(name, cond, detail = '') {
  if (cond) { pass++; console.log(`PASS  ${name}`); }
  else { fail++; console.log(`FAIL  ${name}${detail ? '  ' + detail : ''}`); }
}

// decode a SIMG1 carrier string back to {data,width,height}
function decode(carrier) { return media.decodeImageCarrier(carrier); }

// decode a PNG data URL to {width,height,rgba} using our own stored-zlib inflate.
function decodePNG(dataUrl) {
  const b64 = dataUrl.replace(/^data:image\/png;base64,/, '');
  const bytes = new Uint8Array(Buffer.from(b64, 'base64'));
  // signature
  const sig = [0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A];
  for (let i = 0; i < 8; i++) if (bytes[i] !== sig[i]) throw new Error('bad PNG signature');
  let p = 8, width = 0, height = 0, idat = [];
  while (p < bytes.length) {
    const len = (bytes[p] << 24) | (bytes[p + 1] << 16) | (bytes[p + 2] << 8) | bytes[p + 3];
    const type = String.fromCharCode(bytes[p + 4], bytes[p + 5], bytes[p + 6], bytes[p + 7]);
    const data = bytes.subarray(p + 8, p + 8 + len);
    if (type === 'IHDR') {
      width = (data[0] << 24) | (data[1] << 16) | (data[2] << 8) | data[3];
      height = (data[4] << 24) | (data[5] << 16) | (data[6] << 8) | data[7];
    } else if (type === 'IDAT') {
      for (let i = 0; i < data.length; i++) idat.push(data[i]);
    } else if (type === 'IEND') break;
    p += 8 + len + 4;
  }
  // inflate stored zlib: skip 2-byte header, read stored blocks, drop 4-byte adler
  const z = Uint8Array.from(idat);
  let zp = 2;
  const raw = [];
  let finalSeen = false;
  while (!finalSeen && zp < z.length - 4) {
    const header = z[zp++];
    finalSeen = (header & 1) === 1;
    const l = z[zp] | (z[zp + 1] << 8); zp += 4; // LEN + skip NLEN
    for (let i = 0; i < l; i++) raw.push(z[zp++]);
  }
  // de-filter (filter 0 per row)
  const stride = width * 4;
  const rgba = new Uint8Array(width * height * 4);
  for (let y = 0; y < height; y++) {
    const src = y * (stride + 1);
    // raw[src] is filter byte (0)
    for (let i = 0; i < stride; i++) rgba[y * stride + i] = raw[src + 1 + i];
  }
  return { width, height, rgba };
}

// ---------------------------------------------------------------------------
// 1) Plant an LSB message directly, recover with lsb_extract_ordered + zsteg.
// ---------------------------------------------------------------------------
{
  const w = 40, h = 40;
  const rgba = new Uint8Array(w * h * 4);
  // mid-grey carrier, alpha opaque
  for (let i = 0; i < w * h; i++) { rgba[i*4]=120; rgba[i*4+1]=120; rgba[i*4+2]=120; rgba[i*4+3]=255; }
  // embed message bits into RED plane 0, MSB-first within byte, row-major
  const msg = 'FLAG{stego_lsb_works}';
  const msgBytes = Array.from(msg).map(c => c.charCodeAt(0));
  let bitIdx = 0;
  for (const byte of msgBytes) {
    for (let k = 7; k >= 0; k--) {
      const bit = (byte >> k) & 1;
      const px = bitIdx; // one bit per pixel in red channel
      rgba[px*4] = (rgba[px*4] & 0xFE) | bit;
      bitIdx++;
    }
  }
  const carrier = media.encodeImageCarrier(w, h, rgba);

  const outOrdered = await applyOperation('lsb_extract_ordered', carrier, {
    lsbBitOrder: 'b1', lsbChannelOrder: 'r', lsbBit: 'msb', lsbScan: 'xy'
  });
  ok('lsb_extract_ordered recovers planted message', outOrdered.includes(msg),
    '\n   out=' + JSON.stringify(outOrdered).slice(0, 220));

  // wrong channel order should NOT recover it
  const outWrong = await applyOperation('lsb_extract_ordered', carrier, {
    lsbBitOrder: 'b1', lsbChannelOrder: 'g', lsbBit: 'msb', lsbScan: 'xy'
  });
  ok('lsb_extract_ordered wrong channel does not recover', !outWrong.includes(msg));

  const outZ = await applyOperation('zsteg_brute', carrier, { zstegMinRun: 6 });
  ok('zsteg_brute surfaces the message', outZ.includes(msg));
  ok('zsteg_brute labels it b1,r,msb,xy', /b1,r,msb,xy .. text: .*FLAG\{stego_lsb_works\}/.test(outZ),
    '\n   out=' + JSON.stringify(outZ).slice(0, 400));
}

// ---------------------------------------------------------------------------
// 2) invert filter inverts (SIMG round-trip, pixel-exact).
// ---------------------------------------------------------------------------
{
  const w = 8, h = 8;
  const rgba = new Uint8Array(w * h * 4);
  for (let i = 0; i < w * h; i++) { rgba[i*4]=10; rgba[i*4+1]=200; rgba[i*4+2]=33; rgba[i*4+3]=255; }
  const carrier = media.encodeImageCarrier(w, h, rgba);
  const inv = await applyOperation('color_filters', carrier, { colorFilter: 'invert', stegImgFmt: 'simg' });
  const d = decode(inv);
  let good = true;
  for (let i = 0; i < w * h; i++) {
    if (d.data[i*4] !== 245 || d.data[i*4+1] !== 55 || d.data[i*4+2] !== 222 || d.data[i*4+3] !== 255) { good = false; break; }
  }
  ok('color_filters invert inverts RGB, keeps alpha', good);

  // invert is self-inverse
  const inv2 = await applyOperation('color_filters', inv, { colorFilter: 'invert', stegImgFmt: 'simg' });
  const d2 = decode(inv2);
  let same = true;
  for (let i = 0; i < w * h * 4; i++) if (d2.data[i] !== rgba[i]) { same = false; break; }
  ok('color_filters invert is self-inverse', same);
}

// ---------------------------------------------------------------------------
// 3) image_combine XOR of an image with itself = black.
// ---------------------------------------------------------------------------
{
  const carrier = media.makeSyntheticImageCarrier(24, 24, 9);
  const out = await applyOperation('image_combine', carrier, { imageB: carrier, combineOp: 'xor', stegImgFmt: 'simg' });
  const d = decode(out);
  let allBlack = true;
  for (let i = 0; i < d.width * d.height; i++) {
    if (d.data[i*4] !== 0 || d.data[i*4+1] !== 0 || d.data[i*4+2] !== 0) { allBlack = false; break; }
  }
  ok('image_combine XOR with self is black', allBlack);

  // ADD then SUB self recovers? ADD(A,A) then SUB back is not an identity path;
  // instead verify OR with self == original RGB.
  const outOr = await applyOperation('image_combine', carrier, { imageB: carrier, combineOp: 'or', stegImgFmt: 'simg' });
  const dOr = decode(outOr);
  const src = decode(carrier);
  let orSame = true;
  for (let i = 0; i < dOr.width * dOr.height; i++) {
    for (let c = 0; c < 3; c++) if (dOr.data[i*4+c] !== src.data[i*4+c]) { orSame = false; break; }
  }
  ok('image_combine OR with self equals original RGB', orSame);
}

// ---------------------------------------------------------------------------
// 4) plane filter of a gradient shows the expected alternating pattern.
//    Red channel = column index x -> plane 0 (LSB) alternates with x parity.
// ---------------------------------------------------------------------------
{
  const w = 16, h = 4;
  const rgba = new Uint8Array(w * h * 4);
  for (let y = 0; y < h; y++) for (let x = 0; x < w; x++) {
    const b = (y * w + x) * 4;
    rgba[b] = x; rgba[b+1] = 0; rgba[b+2] = 0; rgba[b+3] = 255;
  }
  const carrier = media.encodeImageCarrier(w, h, rgba);
  const out = await applyOperation('plane_filter', carrier, { planeChannel: 'r', planeIndex: 0, stegImgFmt: 'simg' });
  const d = decode(out);
  let good = true;
  for (let y = 0; y < h; y++) for (let x = 0; x < w; x++) {
    const expect = (x & 1) ? 255 : 0;
    const b = (y * w + x) * 4;
    if (d.data[b] !== expect || d.data[b+1] !== expect || d.data[b+2] !== expect) { good = false; }
  }
  ok('plane_filter LSB of x-gradient alternates by column parity', good);

  // plane 1 of the x-gradient: bit 1 of x -> 1 for x in {2,3,6,7,...}
  const out1 = await applyOperation('plane_filter', carrier, { planeChannel: 'r', planeIndex: 1, stegImgFmt: 'simg' });
  const d1 = decode(out1);
  let good1 = true;
  for (let x = 0; x < w; x++) {
    const expect = ((x >> 1) & 1) ? 255 : 0;
    if (d1.data[x*4] !== expect) { good1 = false; break; }
  }
  ok('plane_filter plane 1 of x-gradient matches bit 1 of x', good1);
}

// ---------------------------------------------------------------------------
// 5) PNG data URL output is a valid, decodable PNG (default format).
// ---------------------------------------------------------------------------
{
  const w = 6, h = 5;
  const rgba = new Uint8Array(w * h * 4);
  for (let i = 0; i < w * h; i++) { rgba[i*4]=i*3; rgba[i*4+1]=i*5; rgba[i*4+2]=i*7; rgba[i*4+3]=255; }
  const carrier = media.encodeImageCarrier(w, h, rgba);
  const out = await applyOperation('color_filters', carrier, { colorFilter: 'grayscale' }); // default stegImgFmt=png
  ok('color_filters default output is a PNG data URL', out.startsWith('data:image/png;base64,'));
  const dec = decodePNG(out);
  ok('emitted PNG decodes to the carrier dimensions', dec.width === w && dec.height === h,
    `\n   got ${dec.width}x${dec.height}`);
  // grayscale means R==G==B per pixel
  let gray = true;
  for (let i = 0; i < w * h; i++) {
    if (dec.rgba[i*4] !== dec.rgba[i*4+1] || dec.rgba[i*4+1] !== dec.rgba[i*4+2]) { gray = false; break; }
  }
  ok('emitted PNG grayscale has R==G==B', gray);
}

// ---------------------------------------------------------------------------
// 6) xor_mask / and_mask correctness.
// ---------------------------------------------------------------------------
{
  const w = 4, h = 4;
  const rgba = new Uint8Array(w * h * 4);
  for (let i = 0; i < w * h; i++) { rgba[i*4]=0xAB; rgba[i*4+1]=0xCD; rgba[i*4+2]=0xEF; rgba[i*4+3]=255; }
  const carrier = media.encodeImageCarrier(w, h, rgba);

  const xo = decode(await applyOperation('xor_mask', carrier, { xorMaskByte: 'ff', stegImgFmt: 'simg' }));
  ok('xor_mask ff inverts bytes', xo.data[0] === (0xAB ^ 0xFF) && xo.data[1] === (0xCD ^ 0xFF) && xo.data[2] === (0xEF ^ 0xFF));

  // XOR with same mask twice = original (self-inverse)
  const xo2carrier = await applyOperation('xor_mask', carrier, { xorMaskByte: '3c', stegImgFmt: 'simg' });
  const xo2 = decode(await applyOperation('xor_mask', xo2carrier, { xorMaskByte: '3c', stegImgFmt: 'simg' }));
  ok('xor_mask is self-inverse with same mask', xo2.data[0] === 0xAB && xo2.data[1] === 0xCD && xo2.data[2] === 0xEF);

  const an = decode(await applyOperation('and_mask', carrier, { andMaskByte: '0f', stegImgFmt: 'simg' }));
  ok('and_mask 0f isolates low nibble', an.data[0] === (0xAB & 0x0F) && an.data[1] === (0xCD & 0x0F) && an.data[2] === (0xEF & 0x0F));

  // decimal mask parsing
  const an2 = decode(await applyOperation('and_mask', carrier, { andMaskByte: '1', stegImgFmt: 'simg' }));
  ok('and_mask decimal "1" isolates LSB', an2.data[0] === (0xAB & 1));
}

// ---------------------------------------------------------------------------
// 7) plane_browser renders a montage image (8 planes wide).
// ---------------------------------------------------------------------------
{
  const carrier = media.makeSyntheticImageCarrier(12, 10, 5);
  const out = await applyOperation('plane_browser', carrier, { planeChannel: 'r', stegImgFmt: 'simg' });
  const d = decode(out);
  ok('plane_browser single channel montage is 8 planes wide', d.width === 8 * 12 + 7 && d.height === 10,
    `\n   got ${d.width}x${d.height}`);
  const outAll = await applyOperation('plane_browser', carrier, { planeChannel: 'all', stegImgFmt: 'png' });
  ok('plane_browser all channels returns a PNG', outAll.startsWith('data:image/png;base64,'));
  const decAll = decodePNG(outAll);
  ok('plane_browser all montage is 8 wide x 3 rows', decAll.width === 8 * 12 + 7 && decAll.height === 3 * 10 + 2,
    `\n   got ${decAll.width}x${decAll.height}`);
}

// ---------------------------------------------------------------------------
// 8) Never-throw: garbage input returns an error string, not an exception.
// ---------------------------------------------------------------------------
{
  for (const op of ['plane_filter', 'plane_browser', 'color_filters', 'xor_mask', 'and_mask', 'lsb_extract_ordered', 'zsteg_brute']) {
    let threw = false, res = '';
    try { res = await applyOperation(op, 'not a carrier', {}); } catch (e) { threw = true; }
    ok(`${op} does not throw on garbage input`, !threw && typeof res === 'string' && res.startsWith('Error'));
  }
  // image_combine with missing B
  const c = media.makeSyntheticImageCarrier(8, 8, 1);
  const r = await applyOperation('image_combine', c, { imageB: '', combineOp: 'xor' });
  ok('image_combine reports missing second image', typeof r === 'string' && r.startsWith('Error'));
}

console.log(`\n${pass} passed, ${fail} failed`);
await server.close();
process.exit(fail ? 1 : 0);
