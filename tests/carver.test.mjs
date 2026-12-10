// Strict embedded-file carver and in-memory archive reader used by the File
// Analyzer. Run: node tests/carver.test.mjs
import { zipSync, gzipSync, zlibSync, strToU8 } from 'fflate';
import { carveScanStrict, carveFiles } from '../src/lib/forensics/forensicsOps.js';
import { openArchive, extractEntry, listZip, crc32 } from '../src/components/binary/lib/archive.js';
import { identifyFile } from '../src/components/binary/lib/core.js';
import { extractIocs } from '../src/lib/binary/iocScan.js';
import { binaryCapabilitiesData } from '../src/lib/binary/binaryAnalysis.js';
import { searchEncoded } from '../src/lib/binary/xorSearch.js';
import * as dz from '../src/components/binary/lib/disasmCore.js';

let pass = 0, fail = 0;
function ok(name, cond, detail = '') {
  if (cond) { pass++; console.log(`PASS  ${name}`); } else { fail++; console.log(`FAIL  ${name}${detail ? `  ${detail}` : ''}`); }
}
const b64 = (s) => new Uint8Array(Buffer.from(s, 'base64'));
const cat = (...parts) => { const n = parts.reduce((a, p) => a + p.length, 0); const o = new Uint8Array(n); let i = 0; for (const p of parts) { o.set(p, i); i += p.length; } return o; };
const rnd = (n, seed = 1) => { const o = new Uint8Array(n); let x = seed; for (let i = 0; i < n; i++) { x = (Math.imul(x, 1103515245) + 12345) >>> 0; o[i] = x >>> 24; } return o; };

// --- fixtures ----------------------------------------------------------------
function png(w = 2, h = 2) {
  const u32 = (n) => [(n >>> 24) & 255, (n >>> 16) & 255, (n >>> 8) & 255, n & 255];
  const chunk = (type, data) => { const t = [...type].map((c) => c.charCodeAt(0)); const body = new Uint8Array([...t, ...data]); return [...u32(data.length), ...body, ...u32(crc32(body))]; };
  const raw = new Uint8Array(h * (1 + w * 3));
  const idat = zlibSync(raw);
  return new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, ...chunk('IHDR', [...u32(w), ...u32(h), 8, 2, 0, 0, 0]), ...chunk('IDAT', [...idat]), ...chunk('IEND', [])]);
}
// Minimal but structurally valid PE32+ (headers + one 512-byte section).
function pe() {
  const b = new Uint8Array(0x400);
  b[0] = 0x4d; b[1] = 0x5a; b[0x3c] = 0x80;
  const p = 0x80;
  b.set([0x50, 0x45, 0, 0], p);
  b[p + 4] = 0x64; b[p + 5] = 0x86; // x64
  b[p + 6] = 1; // one section
  b[p + 20] = 0xf0; // optional header size
  b[p + 22] = 0x22;
  b[p + 24] = 0x0b; b[p + 25] = 0x02; // PE32+
  b[p + 24 + 36] = 0x00; b[p + 24 + 37] = 0x02; // file alignment 0x200
  b[p + 24 + 60] = 0x00; b[p + 24 + 61] = 0x02; // size of headers 0x200
  b[p + 24 + 108] = 16; // number of data directories
  const s = p + 24 + 0xf0;
  b.set([0x2e, 0x74, 0x65, 0x78, 0x74], s); // .text
  b[s + 17] = 0x02; // raw size 0x200
  b[s + 21] = 0x02; // raw pointer 0x200
  return b;
}
const ZIP = zipSync({ 'a.txt': strToU8('hello hello hello hello'), 'dir/b.bin': rnd(3000, 7) });

// --- carver: confirmed items and exact lengths --------------------------------
{
  const p = png();
  const r = carveScanStrict(cat(rnd(40, 3), p, rnd(40, 4))).items;
  ok('PNG inside noise is found at its offset', r.length === 1 && r[0].type === 'PNG' && r[0].offset === 40, JSON.stringify(r));
  ok('PNG length is exact (IEND end)', r[0] && r[0].length === p.length);
}
{
  const exe = pe();
  const r = carveScanStrict(cat(png(), exe)).items;
  const hit = r.find((x) => x.type === 'PE');
  ok('PE appended to a PNG is confirmed', !!hit && hit.offset === png().length, JSON.stringify(r));
  ok('PE length = end of last section', hit && hit.length === 0x400);
}
{
  const bad = pe(); bad[0x80 + 1] = 0x00; // break the PE signature
  ok('MZ without a PE signature is rejected', carveScanStrict(cat(rnd(64, 9), bad)).items.every((x) => x.type !== 'PE'));
}
{
  const noise = rnd(400000, 11);
  // plant bare magics that the old carver reported
  noise.set([0x4d, 0x5a], 1000); noise.set([0x42, 0x4d], 2000); noise.set([0x78, 0x9c], 3000); noise.set([0x50, 0x4b, 3, 4], 4000); noise.set([0x49, 0x49, 0x2a, 0], 5000);
  const r = carveScanStrict(noise).items;
  ok('random data with planted bare magics yields no items', r.length === 0, JSON.stringify(r.slice(0, 5)));
}
{
  const r = carveScanStrict(ZIP).items;
  ok('a ZIP is one item covering the whole file', r.length === 1 && r[0].type === 'ZIP' && r[0].offset === 0 && r[0].length === ZIP.length, JSON.stringify(r));
  const withExe = zipSync({ 'x.exe': pe() }, { level: 0 });
  const r2 = carveScanStrict(withExe).items;
  ok('content inside a ZIP is not reported as embedded', r2.length === 1 && r2[0].type === 'ZIP', JSON.stringify(r2));
}
{
  const pre = pe();
  const sfx = cat(pre, ZIP);
  const r = carveScanStrict(sfx).items;
  ok('ZIP overlay after a PE is found with exact length', r.some((x) => x.type === 'ZIP' && x.offset === pre.length && x.length === ZIP.length), JSON.stringify(r));
}
{
  const payload = strToU8('A'.repeat(500) + 'B'.repeat(500));
  const z = zlibSync(payload);
  const r = carveScanStrict(cat(rnd(33, 5), z, rnd(33, 6))).items;
  ok('zlib stream confirmed by a full inflate', r.length === 1 && r[0].type === 'ZLIB' && r[0].length === z.length && /1000 bytes/.test(r[0].info), JSON.stringify(r));
  const g = gzipSync(payload);
  const r2 = carveScanStrict(cat(rnd(20, 8), g)).items;
  ok('gzip member confirmed with exact length', r2.length === 1 && r2[0].type === 'GZIP' && r2[0].length === g.length, JSON.stringify(r2));
}
{
  const rep = carveFiles(Buffer.from(cat(png(), rnd(100, 2))).toString('hex'), 'report');
  ok('report flags appended data', /APPENDED DATA: 100 byte/.test(rep), rep);
  ok('report has no "length unknown" or tip lines', !/length unknown|carveAction/.test(rep), rep);
}

// --- archives ----------------------------------------------------------------
{
  const l = openArchive(ZIP, 'zip', 't.zip');
  ok('ZIP listing has both entries', l.entries.length === 2 && l.entries.map((e) => e.path).join(',') === 'a.txt,dir/b.bin');
  const e = extractEntry(ZIP, l, 1);
  ok('ZIP deflate entry extracts to the original bytes', e.bytes.length === 3000 && e.bytes.every((v, i) => v === rnd(3000, 7)[i]));
  const sfx = cat(pe(), ZIP);
  const l2 = listZip(sfx);
  ok('prepended stub is detected and offsets adjusted', l2.warnings.some((w) => /precede the archive/.test(w)) && extractEntry(sfx, l2, 0).bytes.length === 23);
}
{
  // `zip -P pw123` (ZipCrypto, data descriptor) and 7-Zip AES-256, both holding readme.txt = "hello readme\n"
  const zc = b64('UEsDBAoACQAAAFKOiV1G10SLGQAAAA0AAAAKABwAcmVhZG1lLnR4dFVUCQAD24YZa9uGGWt1eAsAAQT1AQAABAAAAAAdjxF41jUI1mjEJDz22wHywS1JMMOPGM7QUEsHCEbXRIsZAAAADQAAAFBLAQIeAwoACQAAAFKOiV1G10SLGQAAAA0AAAAKABgAAAAAAAEAAACkgQAAAAByZWFkbWUudHh0VVQFAAPbhhlrdXgLAAEE9QEAAAQAAAAAUEsFBgAAAAABAAEAUAAAAG0AAAAAAA==');
  const aes = b64('UEsDBDMDAQBjAFKOiV0AAAAAKQAAAA0AAAAKAAsAcmVhZG1lLnR4dAGZBwACAEFFAwAAWgBwcM19hiEaHHM8caPTMyckCNaCWbURTtxfrBmJqoHCwOyUiDY63alQSwECPwMzAwEAYwBSjoldAAAAACkAAAANAAAACgAvAAAAAAAAACCApIEAAAAAcmVhZG1lLnR4dAoAIAAAAAAAAQAYAIA/Dmn9h90BgD8Oaf2H3QGAPw5p/YfdAQGZBwACAEFFAwAAUEsFBgAAAAABAAEAZwAAAFwAAAAAAA==');
  for (const [name, z, enc] of [['ZipCrypto', zc, 'ZipCrypto'], ['AES-256', aes, 'AES-256']]) {
    const l = openArchive(z, 'zip');
    ok(`${name}: entry reported as encrypted`, l.entries[0].encrypted && l.entries[0].encryption === enc, l.entries[0].encryption);
    let code = '';
    try { extractEntry(z, l, 0, {}); } catch (e) { code = e.code; }
    ok(`${name}: no password -> PASSWORD`, code === 'PASSWORD', code);
    try { extractEntry(z, l, 0, { password: 'nope' }); code = ''; } catch (e) { code = e.code; }
    ok(`${name}: wrong password -> BAD_PASSWORD`, code === 'BAD_PASSWORD', code);
    const r = extractEntry(z, l, 0, { password: 'pw123' });
    ok(`${name}: right password decrypts`, Buffer.from(r.bytes).toString() === 'hello readme\n' && !r.warnings.length, JSON.stringify(Buffer.from(r.bytes).toString()));
  }
}
{
  // forged size: declared 10 bytes, inflates to 100000
  const big = zipSync({ 'bomb.bin': new Uint8Array(100000) });
  const z = big.slice();
  const l = listZip(z);
  const e = l.entries[0];
  const cd = z.length - 22 - (46 + 8); // central directory entry start (no extra fields)
  z[cd + 24] = 10; z[cd + 25] = 0; z[cd + 26] = 0; z[cd + 27] = 0;
  const l2 = listZip(z);
  let code = '';
  try { extractEntry(z, l2, 0); } catch (err) { code = err.code; }
  ok('inflating past the declared size is stopped (bomb pattern)', code === 'LIES', `${code} declared=${l2.entries[0].size} orig=${e.size}`);
  let code2 = '';
  try { extractEntry(big, l, 0, { limit: 5000 }); } catch (err) { code2 = err.code; }
  ok('output limit is enforced', code2 === 'TOO_BIG' || code2 === 'LIES', code2);
}
{
  // tar inside gzip is listed directly
  const name = 'payload/x.txt';
  const data = strToU8('tar payload');
  const h = new Uint8Array(512);
  h.set(strToU8(name), 0); h.set(strToU8('0000644\0'), 100); h.set(strToU8('0000000\0'), 108); h.set(strToU8('0000000\0'), 116);
  h.set(strToU8(data.length.toString(8).padStart(11, '0') + '\0'), 124); h.set(strToU8('00000000000\0'), 136); h[156] = 0x30; h.set(strToU8('ustar\x0000'), 257);
  h.fill(32, 148, 156);
  let sum = 0; for (const v of h) sum += v;
  h.set(strToU8(sum.toString(8).padStart(6, '0') + '\0 '), 148);
  const body = new Uint8Array(512); body.set(data);
  const tar = cat(h, body, new Uint8Array(1024));
  const l = openArchive(gzipSync(tar), 'gzip', 'x.tar.gz');
  ok('tar.gz is listed as TAR entries', l.kind === 'tar' && l.entries.length === 1 && l.entries[0].path === name, JSON.stringify(l.entries && l.entries.map((e) => e.path)));
  ok('tar.gz entry extracts', Buffer.from(extractEntry(gzipSync(tar), l, 0).bytes).toString() === 'tar payload');
}

// --- MZ stubs without a valid PE header ------------------------------------------
{
  const stub = new Uint8Array([0x4d, 0x5a, ...new Array(20).fill(0x90)]);
  ok('short MZ stub is a DOS MZ executable', identifyFile(stub).type === 'DOS MZ executable / truncated PE', identifyFile(stub).type);
  const hdr = new Uint8Array(0x40); hdr.set([0x4d, 0x5a, 0x90, 0, 3, 0, 0, 0, 4]); hdr[0x3c] = 0x80;
  ok('DOS header with e_lfanew past the end is a truncated PE', /^Truncated PE/.test(identifyFile(hdr).type), identifyFile(hdr).type);
  ok('ASCII text starting with MZ stays text', identifyFile(strToU8('MZ is a two-letter word used in this sentence.')).family === 'text');
  ok('full PE is unaffected', /PE/.test(identifyFile(pe()).type) && !/Truncated/.test(identifyFile(pe()).type), identifyFile(pe()).type);
}

// --- indicator noise ------------------------------------------------------------
{
  const paths = (s) => extractIocs(strToU8(s)).indicators.filter((i) => i.category === 'windows_path');
  ok('"D:\\U" is not a Windows path', paths('xx D:\\U yy').length === 0);
  ok('real Windows path is high confidence', paths('C:\\Windows\\System32\\cmd.exe').some((i) => i.confidence === 'high'));
  const r = rnd(4096, 7); r.set(strToU8('\0C:\\Windows\\evil.dll\0'), 2000);
  const hit = extractIocs(r).indicators.find((i) => i.category === 'windows_path');
  ok('path inside high-entropy data is low confidence', hit && hit.confidence === 'low' && hit.tags.includes('in high-entropy data'), JSON.stringify(hit));
}

// --- capability names keep their real casing --------------------------------------
{
  const caps = binaryCapabilitiesData(strToU8('\0VirtualAllocEx\0WriteProcessMemory\0CreateRemoteThread\0Software\\Microsoft\\Windows\\CurrentVersion\\Run\0'));
  const names = caps.groups.flatMap((g) => g.items.map((x) => x.name));
  ok('API names keep their casing', names.includes('VirtualAllocEx') && names.includes('WriteProcessMemory'), names.join(','));
  ok('registry path keeps its casing', names.some((x) => x === '\\CurrentVersion\\Run' || x === 'CurrentVersion\\Run' || x === 'Software\\Microsoft\\Windows\\CurrentVersion\\Run'), names.join(','));
}

// --- encoded-content search reports progress -----------------------------------------
{
  const seen = [];
  const t0 = Date.now();
  const res = searchEncoded(rnd(1 << 20, 3), { onProgress: (p) => seen.push(p) });
  ok('searchEncoded reports phases and ends at 1', seen.length >= 5 && seen[seen.length - 1].fraction === 1 && seen.every((p, i) => !i || p.fraction >= seen[i - 1].fraction), `${seen.length} ${Date.now() - t0} ms`);
  ok('searchEncoded without onProgress still works', Array.isArray(searchEncoded(rnd(4096, 4)).hits) && Array.isArray(res.hits));
}

// --- disassembly listing (worker side of the Disassembly tab) ------------------------
{
  // x64: sub rsp,0x28 / call +5 / nop x3 / add rsp,0x28 / ret, then the call target: xor eax,eax / ret
  const code = Uint8Array.from([0x48, 0x83, 0xec, 0x28, 0xe8, 0x08, 0x00, 0x00, 0x00, 0x90, 0x90, 0x90, 0x48, 0x83, 0xc4, 0x28, 0xc3, 0x31, 0xc0, 0xc3]);
  const big = new Uint8Array(600 * 1024).fill(0x90); big.set(code, big.length - code.length);
  const r = await dz.buildListing(code, { raw: true, arch: 'x86', mode: '64', base: 0x1000 });
  if (r.summary.unavailable) ok('disassembly engine available in tests', false);
  else {
    const L = r.listing;
    ok('raw x64 listing decodes every instruction', r.summary.ok && L.n === 9, String(L.n));
    ok('call target resolves to an instruction', L.find(L.target[1]) === 7, String(L.find(L.target[1])));
    ok('search finds by mnemonic', dz.search(L, 'xor', 0, false).i === 7);
    ok('text copy has address and mnemonic', /00001000\s+4883ec28\s+sub rsp, 0x28/.test(dz.text(L, 0, 0)), dz.text(L, 0, 0));
    let prog = 0;
    const rb = await dz.buildListing(big, { raw: true, arch: 'x86', mode: '64' }, () => prog++);
    ok('chunked listing covers a 600 KB blob without gaps', rb.listing.n === big.length - code.length + 9 && rb.listing.addr[rb.listing.n - 1] === big.length - 1, String(rb.listing.n));
    ok('chunked listing reports progress', prog >= 2, String(prog));
  }
}

console.log(`carver.test.mjs: ${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
