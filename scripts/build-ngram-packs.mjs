#!/usr/bin/env node
// Letter 4-/5-gram packs for texts without word spaces (patristocrats).
//
// Sources (downloaded at build time into a scratch folder, never stored in the repo):
//  * English: Project Gutenberg books, public domain in the USA (plain text,
//    https://www.gutenberg.org/cache/epub/<id>/pg<id>.txt), the ids in GUTENBERG_IDS
//    below (102 books with "Language: English"), PG header and footer stripped.
//  * Polish: Wolne Lektury (https://wolnelektury.pl), books of kind "Epika" or
//    "Dramat" from the catalogue API (https://wolnelektury.pl/api/books/), plain
//    text https://wolnelektury.pl/media/book/txt/<slug>.txt, kept only when the
//    footer says "Ten utwór nie jest objęty majątkowym prawem autorskim i znajduje
//    się w domenie publicznej" (public domain); first ~70 MB in catalogue order.
//
// Usage:
//   node scripts/build-ngram-packs.mjs download-en <dir>
//   node scripts/build-ngram-packs.mjs download-pl <dir>
//   node scripts/build-ngram-packs.mjs en <dir> [--exclude a,b]
//   node scripts/build-ngram-packs.mjs pl <dir> [--exclude a,b]
// Output: src/lib/analysis/lang/{en,pl}-ngram.bin and pl-fold-ngram.bin (gzip). Layout in packs.js
// (decodeNgramPack): "BSLN" u8 1, sections { u8 K, u8 n, u8 kind, f32 floor, data }.
//   4-gram: dense K^4 conditional log10 P(d | abc) (interpolated absolute discounting)
//   5-gram back-off weights: dense K^4 (kind 2), q of a(context), 0 = context never seen
//   5-gram: sparse, only cells that differ from the back-off estimate, count >= MINC
// Values q = round(-log10 P * 20), 1..255. Polish has two alphabets: 35 letters
// (with diacritics, q, v, x) and folded to a-z.
import { readFileSync, readdirSync, writeFileSync } from 'fs';
import { gzipSync } from 'zlib';
import path from 'path';

const GUTENBERG_IDS = [1342,11,84,1661,2701,98,1952,74,76,345,2600,1400,768,158,161,105,121,141,36,35,5230,1260,219,2554,1184,135,120,236,43,174,4300,2814,2148,1080,16,55,1232,30254,2591,1497,3207,829,2542,4363,5200,1250,203,215,910,1322,160,514,2097,863,1155,2852,3289,244,108,834,155,583,1695,8486,61,2680,3600,4217,2160,1998,7370,132,3825,996,4085,730,766,580,2638,600,2610,1257,6130,3296,45,113,271,1727,1259,3176,205,1399,41,940,46,2833,103,164,1268,2488,3268,5740,1404,2160,4078,23,1064,33,2641,7849,8800,1251,2009,24022,1023,140,1837,2775,6761,3420,2891,766,1260,28885,19337,10007,145,2852,1597,5827,2226,3090,2097,22381,375,1640,1201,11030,1026,766,4276,4280,1934,2591,16389,3748,2229,964,2413,25305,15399,421,1257,1513,2814,1342];

async function downloadEn(dir) {
  const fs = await import('node:fs');
  let total = 0, n = 0;
  for (const id of [...new Set(GUTENBERG_IDS)]) {
    if (total > 80e6) break;
    const f = `${dir}/pg${id}.txt`;
    if (fs.existsSync(f)) { total += fs.statSync(f).size; continue; }
    const r = await fetch(`https://www.gutenberg.org/cache/epub/${id}/pg${id}.txt`);
    if (!r.ok) continue;
    const t = await r.text();
    if (!/Language: English/.test(t.slice(0, 3000))) continue;
    fs.writeFileSync(f, t); total += t.length; n++;
    await new Promise(res => setTimeout(res, 300));
  }
  console.log('downloaded', n, 'books', total, 'bytes');
}
async function downloadPl(dir) {
  const fs = await import('node:fs');
  const books = await (await fetch('https://wolnelektury.pl/api/books/')).json();
  const slugs = books.filter(b => /Epika|Dramat/.test(b.kind)).map(b => b.href.replace(/\/$/, '').split('/').pop());
  let total = 0, n = 0;
  for (const slug of slugs) {
    if (total > 70e6) break;
    const f = `${dir}/${slug}.txt`;
    if (fs.existsSync(f)) { total += fs.statSync(f).size; continue; }
    const r = await fetch(`https://wolnelektury.pl/media/book/txt/${slug}.txt`);
    if (!r.ok) continue;
    const t = await r.text();
    if (!/domenie publicznej/.test(t.slice(-3000))) continue;
    fs.writeFileSync(f, t); total += t.length; n++;
    await new Promise(res => setTimeout(res, 150));
  }
  console.log('downloaded', n, 'books', total, 'bytes');
}
if (process.argv[2] === 'download-en') { await downloadEn(process.argv[3]); process.exit(0); }
if (process.argv[2] === 'download-pl') { await downloadPl(process.argv[3]); process.exit(0); }
const [lang, DIR] = process.argv.slice(2);
const exIdx = process.argv.indexOf('--exclude');
const EXCLUDE = new Set(exIdx >= 0 ? process.argv[exIdx + 1].split(',') : []);
const HERE = path.dirname(new URL(import.meta.url).pathname);
const OUT = process.env.NGRAM_OUT || path.resolve(HERE, `../src/lib/analysis/lang/${lang}-ngram.bin`);
const FOLD = { 'ą': 'a', 'ć': 'c', 'ę': 'e', 'ł': 'l', 'ń': 'n', 'ó': 'o', 'ś': 's', 'ź': 'z', 'ż': 'z' };
const alphabets = lang === 'pl' ? ['aąbcćdeęfghijklłmnńoópqrsśtuvwxyzźż', 'abcdefghijklmnopqrstuvwxyz'] : ['abcdefghijklmnopqrstuvwxyz'];
const MINC = Number(process.env.MINC || 3);
const DIFF = Number(process.env.DIFF || 0.12);
const BO = -0.5; // matches packs.js
// letter streams: each paragraph -> letters only (spaces, punctuation and digits dropped)
const streams = [];
let files = 0;
for (const f of readdirSync(DIR).filter(f => f.endsWith('.txt') && !EXCLUDE.has(f.replace(/\.txt$/, ''))).sort()) {
  let t = readFileSync(path.join(DIR, f), 'utf8');
  if (lang === 'pl') { const c = t.indexOf('\n-----'); if (c > 0) t = t.slice(0, c); }
  else { const s0 = t.indexOf('*** START'); const e0 = t.indexOf('*** END'); if (s0 >= 0) t = t.slice(t.indexOf('\n', s0), e0 > s0 ? e0 : undefined); }
  t = t.toLowerCase();
  for (const para of t.split(/\n\s*\n/)) streams.push(para);
  files++;
}
const sections = [];
for (const ALPHA of alphabets) {
  const K = ALPHA.length;
  const IDX = new Map([...ALPHA].map((c, i) => [c, i]));
  const fold = K === 26 && lang === 'pl';
  const c1 = new Float64Array(K), c2 = new Float64Array(K ** 2), c3 = new Float64Array(K ** 3), c4 = new Float64Array(K ** 4);
  const c5 = new Map();
  let total = 0;
  for (const para of streams) {
    const s = [];
    for (const ch0 of para) { const ch = fold ? (FOLD[ch0] || ch0) : ch0; const i = IDX.get(ch); if (i !== undefined) s.push(i); }
    for (let i = 0; i < s.length; i++) {
      total++;
      c1[s[i]]++;
      if (i >= 1) c2[s[i - 1] * K + s[i]]++;
      if (i >= 2) c3[(s[i - 2] * K + s[i - 1]) * K + s[i]]++;
      if (i >= 3) c4[((s[i - 3] * K + s[i - 2]) * K + s[i - 1]) * K + s[i]]++;
      if (i >= 4) { const k = (((s[i - 4] * K + s[i - 3]) * K + s[i - 2]) * K + s[i - 1]) * K + s[i]; c5.set(k, (c5.get(k) || 0) + 1); }
    }
  }
  // interpolated absolute discounting: P(e|ctx) = max(c - D, 0)/c(ctx) + a(ctx) P(e|shorter ctx),
  // a(ctx) = D * distinct continuations / c(ctx); unseen contexts use the shorter context alone
  const D = 0.75;
  const p1 = new Float64Array(K);
  for (let a = 0; a < K; a++) p1[a] = Math.log10((c1[a] + 0.5) / (total + 0.5 * K));
  const condTable = (cn, lower, n) => {
    const Kc = K ** (n - 1);
    const ctx = new Float64Array(Kc), distinct = new Float64Array(Kc);
    for (let i = 0; i < cn.length; i++) if (cn[i] > 0) { const c = Math.floor(i / K); ctx[c] += cn[i]; distinct[c]++; }
    const out = new Float64Array(K ** n);
    const Kl = K ** (n - 1);
    for (let i = 0; i < out.length; i++) {
      const c = Math.floor(i / K), cx = ctx[c];
      const low = Math.pow(10, lower[i % Kl]);
      out[i] = cx > 0 ? Math.log10(Math.max(cn[i] - D, 0) / cx + D * distinct[c] / cx * low) : Math.log10(low);
    }
    return out;
  };
  const l2 = condTable(c2, p1, 2), l3 = condTable(c3, l2, 3), l4 = condTable(c4, l3, 4);
  const q = (lp) => Math.max(1, Math.min(255, Math.round(-lp * 20)));
  const dense4 = Buffer.alloc(K ** 4);
  for (let i = 0; i < l4.length; i++) dense4[i] = q(l4[i]);
  // order 5: context counts and back-off weights a(ctx) (dense over K^4 contexts, q units; 0 = context unseen)
  const K4 = K ** 4;
  const ctx5 = new Float64Array(K4), dist5 = new Float64Array(K4);
  for (const [k, c] of c5) { const cx = Math.floor(k / K); ctx5[cx] += c; dist5[cx]++; }
  const alphaQ = Buffer.alloc(K4);
  for (let cx = 0; cx < K4; cx++) alphaQ[cx] = ctx5[cx] > 0 ? Math.max(1, Math.min(255, Math.round(-Math.log10(D * dist5[cx] / ctx5[cx]) * 20))) : 0;
  const kept = [];
  for (const [k, c] of c5) {
    if (c < MINC) continue;
    const cx = Math.floor(k / K);
    const lp = Math.log10((c - D) / ctx5[cx] + D * dist5[cx] / ctx5[cx] * Math.pow(10, l4[k % K4]));
    const guess = -(q(l4[k % K4]) + alphaQ[cx]) / 20;
    if (Math.abs(lp - guess) < DIFF) continue;
    kept.push([k, q(lp)]);
  }
  kept.sort((a, b) => a[0] - b[0]);
  const vb = [];
  let prev = 0;
  for (const [k] of kept) { let d = k - prev; prev = k; while (d >= 128) { vb.push((d % 128) | 128); d = Math.floor(d / 128); } vb.push(d); }
  const floorBuf = Buffer.alloc(4);
  floorBuf.writeFloatLE(-6);
  const sec = [];
  sec.push(Buffer.from([K, 4, 0]), floorBuf, dense4);
  sec.push(Buffer.from([K, 5, 2]), floorBuf, alphaQ);
  const cnt = Buffer.alloc(4); cnt.writeUInt32LE(kept.length);
  sec.push(Buffer.from([K, 5, 1]), floorBuf, cnt, Buffer.from(vb), Buffer.from(kept.map(x => x[1])));
  sections.push([K, sec]);
  console.log(JSON.stringify({ K, letters: total, distinct5: c5.size, kept5: kept.length }));
}
// one file per alphabet: {en,pl}-ngram.bin (Polish: 35 letters) and
// pl-fold-ngram.bin (Polish folded to a-z), each fetched only when needed
for (const [K, parts] of sections) {
  const out = lang === 'pl' && K === 26 ? OUT.replace(/pl-ngram\.bin$/, 'pl-fold-ngram.bin') : OUT;
  const raw = Buffer.concat([Buffer.from('BSLN'), Buffer.from([1]), ...parts]);
  const gz = gzipSync(raw, { level: 9 });
  writeFileSync(out, gz);
  console.log(JSON.stringify({ lang, K, out, files, rawBytes: raw.length, gzipBytes: gz.length }));
}
