// Evaluation of the identify engine on held-out data.
// Usage: nice node scripts/identify/eval.mjs <corpusDir> <cryptoSamplesDir> <outJson> [perCell=60]
// The classical set uses the TEST books only (never seen in training or calibration).
import fs from 'node:fs';
import path from 'node:path';
import zlib from 'node:zlib';
import crypto from 'node:crypto';
import { loadBooks, rng, passage } from './corpus.mjs';
import { generate, CLASSES } from './gen.mjs';

const [dir, cdir, outPath, perArg] = process.argv.slice(2);
const PER = Number(perArg || 60);
const L = '../../src/lib/';
const imp = (p) => import(new URL(L + p, import.meta.url));
const { classifyClassical, MIN_SYMBOLS } = await imp('analysis/identify/classical.js');
const { identify } = await imp('analysis/identify/index.js');
const { identifyLayers } = await imp('analysis/identify/layers.js');
const { detectCipherType, ncidClassify } = await imp('analysis/cryptanalysis.js');
const { classifyCipher, parseCipher } = await imp('analysis/cryptogram.js');
const { detectInput } = await imp('analysis/detect.js');
const now = () => performance.now();
const R = {};

// ---------------------------------------------------------------------------
// A. classical head
// ---------------------------------------------------------------------------
const BUCKETS = [20, 50, 100, 200, 500];
const books = { en: loadBooks(dir, 'en', 'test'), pl: loadBooks(dir, 'pl', 'test') };
const r = rng(424242);
const samples = [];
for (const lang of ['en', 'pl']) for (const cls of CLASSES) {
  if ((cls === 'plain_en' && lang === 'pl') || (cls === 'plain_pl' && lang === 'en')) continue;
  for (const n of BUCKETS) for (let i = 0; i < PER; i++) samples.push({ ...generate(cls, lang, n, books, r), bucket: n });
}
const mapBanner = (k) => ({ plaintext: 'plain', transposition: 'transposition', polyalphabetic: 'periodic', substitution: 'mono', homophonic: 'homophonic', data: 'random' })[k] || 'abstain';
function mapDetect(f) {
  const likely = f.findings.find(x => x.label === 'likely');
  if (!likely) return f.findings.some(x => /Too little text/.test(x.cipher)) ? 'abstain' : 'abstain';
  const c = likely.cipher;
  if (/Plaintext/.test(c)) return 'plain';
  if (/Transposition/.test(c)) return 'transposition';
  if (/Caesar|Monoalphabetic/.test(c)) return 'mono';
  if (/Polyalphabetic/.test(c)) return 'periodic';
  return 'random';
}
function mapNcid(n) {
  if (!n || !n.ranking.length) return 'abstain';
  const c = n.ranking[0].cls;
  if (/Transposition/.test(c)) return 'transposition';
  if (/Monoalphabetic/.test(c)) return 'mono';
  if (/Polyalphabetic/.test(c)) return 'periodic';
  if (/Polygraphic/.test(c)) return 'digraphic';
  if (/ADFG/.test(c)) return 'fractionating';
  if (/Homophonic/.test(c)) return 'homophonic';
  if (/Random/.test(c)) return 'random';
  return 'abstain';
}
const same = (pred, cls) => pred === cls || (pred === 'plain' && cls.startsWith('plain'));

const conf = {}; const cell = {}; const legacyCells = {}; const calib = Array.from({ length: 10 }, () => ({ n: 0, sumP: 0, ok: 0 }));
const old = { banner: {}, detect: {}, ncid: {} };
const times = [];
let abst = 0;
const confAll = {}; for (const a of CLASSES) { confAll[a] = {}; for (const b of [...CLASSES, 'insufficient']) confAll[a][b] = 0; }
const confLang = { en: JSON.parse(JSON.stringify(confAll)), pl: JSON.parse(JSON.stringify(confAll)) };
const subStats = {};
for (const s of samples) {
  const t0 = now();
  const res = classifyClassical(s.text);
  times.push({ ms: now() - t0, n: s.bucket });
  {
    const lg = classifyClassical(s.text, { legacy: true });
    for (const k of ['all', s.lang, `${s.lang}|${s.bucket}`, `${s.lang}|${s.cls}`]) {
      const c = legacyCells[k] = legacyCells[k] || { n: 0, top1: 0, top3: 0, abstain: 0 };
      c.n++;
      if (lg.status !== 'ok') c.abstain++;
      else { if (lg.hypotheses[0].family === s.cls) c.top1++; if (lg.hypotheses.slice(0, 3).some(h => h.family === s.cls)) c.top3++; }
    }
  }
  const keyB = `${s.lang}|${s.bucket}`, keyC = `${s.lang}|${s.cls}`;
  for (const k of [keyB, keyC, `${s.lang}|${s.cls}|${s.bucket}`, `all|${s.bucket}`, `all|${s.cls}`, 'all', s.lang, s.lang === 'pl' ? `pl-${s.dia}` : 'en-fold', s.lang === 'pl' ? `pl-${s.dia}|${s.bucket}` : 'en-x']) cell[k] = cell[k] || { n: 0, top1: 0, top3: 0, abstain: 0 };
  const keys = [keyB, keyC, `${s.lang}|${s.cls}|${s.bucket}`, `all|${s.bucket}`, `all|${s.cls}`, 'all', s.lang, s.lang === 'pl' ? `pl-${s.dia}` : 'en-fold', s.lang === 'pl' ? `pl-${s.dia}|${s.bucket}` : 'en-x'];
  if (res.status !== 'ok') {
    abst++; confAll[s.cls].insufficient++; confLang[s.lang][s.cls].insufficient++;
    for (const k of keys) { cell[k].n++; cell[k].abstain++; }
  } else {
    const top = res.hypotheses[0];
    const ok1 = top.family === s.cls, ok3 = res.hypotheses.slice(0, 3).some(h => h.family === s.cls);
    confAll[s.cls][top.family]++; confLang[s.lang][s.cls][top.family]++;
    for (const k of keys) { cell[k].n++; if (ok1) cell[k].top1++; if (ok3) cell[k].top3++; }
    const b = Math.min(9, Math.floor(top.p * 10)); calib[b].n++; calib[b].sumP += top.p; if (ok1) calib[b].ok++;
    if (ok1 && s.cls === 'mono') { const sk = `${s.sub}`; subStats[sk] = subStats[sk] || { n: 0, ok: 0, preds: {} }; subStats[sk].n++; const want = { caesar: 'caesar', rot13: 'rot13', atbash: 'atbash', affine: 'affine' }[s.sub] || 'keyword'; const got = top.sub || 'none'; subStats[sk].preds[got] = (subStats[sk].preds[got] || 0) + 1; if (got === want || (want === 'caesar' && got === 'rot13') || (s.sub === 'caesar_pl' && got === 'keyword') || (s.sub === 'random_pl' && got === 'keyword')) subStats[sk].ok++; }
    if (ok1 && s.cls === 'periodic') { const pk = 'period|' + s.bucket; subStats[pk] = subStats[pk] || { n: 0, exact: 0, multiple: 0 }; subStats[pk].n++; if (top.period === s.keyLen) subStats[pk].exact++; else if (top.period && top.period % s.keyLen === 0) subStats[pk].multiple++; }
  }
  // old classifiers on the same sample
  let ban; try { const p = parseCipher(s.text); ban = p.length < 8 ? 'abstain' : mapBanner(classifyCipher(p).kind); } catch { ban = 'error'; }
  const det = mapDetect(detectCipherType(s.text));
  const nc = mapNcid(ncidClassify(s.text));
  for (const [name, pred] of [['banner', ban], ['detect', det], ['ncid', nc]]) {
    for (const k of [`${s.lang}|${s.bucket}`, `${s.lang}|${s.cls}`, 'all', s.lang, s.lang === 'pl' ? `pl-${s.dia}` : 'en-fold']) {
      old[name][k] = old[name][k] || { n: 0, ok: 0, abstain: 0 };
      old[name][k].n++; if (same(pred, s.cls)) old[name][k].ok++; if (pred === 'abstain') old[name][k].abstain++;
    }
  }
}
// Polish mono with diacritics: how did the old banner label them?
const plMonoDia = samples.filter(s => s.lang === 'pl' && s.cls === 'mono' && s.sub === 'random_pl' && s.bucket >= 100);
const bannerOnPlMonoDia = {}; const newOnPlMonoDia = {};
for (const s of plMonoDia) {
  const k = classifyCipher(parseCipher(s.text)).kind; bannerOnPlMonoDia[k] = (bannerOnPlMonoDia[k] || 0) + 1;
  const n = classifyClassical(s.text).hypotheses[0].family; newOnPlMonoDia[n] = (newOnPlMonoDia[n] || 0) + 1;
}
times.sort((a, b) => a.ms - b.ms);
const t500 = times.filter(t => t.n === 500).map(t => t.ms).sort((a, b) => a - b);
R.classical = {
  legacyCells,
  samples: samples.length, perCell: PER, buckets: BUCKETS, minSymbols: MIN_SYMBOLS, abstained: abst,
  cells: cell, confusion: confAll, confusionByLang: confLang,
  calibration: calib.map((c, i) => ({ bin: `${i / 10}-${(i + 1) / 10}`, n: c.n, meanP: c.n ? +(c.sumP / c.n).toFixed(4) : null, accuracy: c.n ? +(c.ok / c.n).toFixed(4) : null })),
  ece: +(calib.reduce((a, c) => a + (c.n ? Math.abs(c.sumP / c.n - c.ok / c.n) * c.n : 0), 0) / calib.reduce((a, c) => a + c.n, 0)).toFixed(4),
  old, monoSubLabels: subStats,
  plMonoDiacritics100plus: { n: plMonoDia.length, oldBanner: bannerOnPlMonoDia, newEngine: newOnPlMonoDia },
  timeMs: { median: times[Math.floor(times.length / 2)].ms, p95: times[Math.floor(times.length * 0.95)].ms, median500: t500[Math.floor(t500.length / 2)], p95_500: t500[Math.floor(t500.length * 0.95)], max: times[times.length - 1].ms },
};
console.log('classical done', JSON.stringify(R.classical.cells.all), 'ece', R.classical.ece);

// ---------------------------------------------------------------------------
// A2. short texts WITH word spaces: monoalphabetic vs Vigenere (before / after)
// ---------------------------------------------------------------------------
{
  const { encryptCryptogram } = await imp('analysis/cryptogram.js');
  const { caesar } = await imp('cipher/caesar.js');
  const { atbashCipher } = await imp('cipher/atbashCipher.js');
  const { vigenereEncode } = await imp('cipher/vigenereEncode.js');
  const FOLDM = { ą: 'a', ć: 'c', ę: 'e', ł: 'l', ń: 'n', ó: 'o', ś: 's', ź: 'z', ż: 'z', Ą: 'A', Ć: 'C', Ę: 'E', Ł: 'L', Ń: 'N', Ó: 'O', Ś: 'S', Ź: 'Z', Ż: 'Z' };
  const foldS = (x) => x.replace(/[ąćęłńóśźżĄĆĘŁŃÓŚŹŻ]/g, c => FOLDM[c]);
  const AZ = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ';
  const rs = rng(31337);
  const rw = (lo, hi) => { let t = ''; const n = lo + Math.floor(rs() * (hi - lo + 1)); for (let i = 0; i < n; i++) t += AZ[Math.floor(rs() * 26)]; return t; };
  const icOf = (x) => { const L = x.toUpperCase().replace(/[^A-Z]/g, ''); const c = new Array(26).fill(0); for (const ch of L) c[ch.charCodeAt(0) - 65]++; let v = 0; for (const k of c) v += k * (k - 1); return L.length > 1 ? v / (L.length * (L.length - 1)) : 0; };
  const LENS = [15, 20, 35, 50, 67, 80];
  const PER_S = 200;
  const S = {};
  for (const lang of ['en', 'pl']) for (const n of LENS) for (const kind of ['mono', 'vigenere']) {
    const key = `${lang}|${n}|${kind}`;
    const c = S[key] = { n: 0, after: { top1: 0, wrongOver50: 0, uncertain: 0, insufficient: 0 }, before: { top1: 0, wrongOver50: 0, insufficient: 0 }, lowIC: 0, subs: {} };
    for (let i = 0; i < PER_S; i++) {
      // a quarter of the samples are pangram-like: plaintext letter IC below 0.05
      let plain = passage(books[lang], n, rs);
      if (i % 4 === 0) { for (let t = 0; t < 400 && icOf(plain) >= 0.05; t++) plain = passage(books[lang], n, rs); }
      if (icOf(plain) < 0.05) c.lowIC++;
      const keep = lang === 'pl' && rs() < 0.5;
      let text, sub;
      if (kind === 'mono') {
        sub = ['random', 'caesar', 'atbash', 'keyword'][i % 4];
        if (sub === 'random') text = keep ? encryptCryptogram(plain, { lang: 'pl', seed: 1 + Math.floor(rs() * 1e9) }).ciphertext : encryptCryptogram(foldS(plain), { lang: 'en', seed: 1 + Math.floor(rs() * 1e9) }).ciphertext;
        else if (sub === 'caesar') text = caesar(foldS(plain), 1 + Math.floor(rs() * 25));
        else if (sub === 'atbash') text = atbashCipher(foldS(plain));
        else text = encryptCryptogram(foldS(plain), { lang: 'en', keyword: rw(4, 10) }).ciphertext;
      } else { sub = 'vigenere'; text = vigenereEncode(keep ? plain : foldS(plain), rw(3, 10)); }
      if (rs() < 0.5) text = text.toUpperCase();
      const want = kind === 'mono' ? 'mono' : 'periodic';
      c.n++;
      const a = classifyClassical(text), b = classifyClassical(text, { legacy: true });
      if (a.status !== 'ok') c.after.insufficient++;
      else { const t = a.hypotheses[0]; if (t.family === want) c.after.top1++; else if (t.p > 0.5) c.after.wrongOver50++; if (a.uncertain) c.after.uncertain++; c.subs[sub] = c.subs[sub] || { n: 0, ok: 0 }; c.subs[sub].n++; if (t.family === want) c.subs[sub].ok++; }
      if (b.status !== 'ok') c.before.insufficient++;
      else { const t = b.hypotheses[0]; if (t.family === want) c.before.top1++; else if (t.p > 0.5) c.before.wrongOver50++; }
    }
  }
  R.spaced = { lengths: LENS, perCell: PER_S, cells: S };
  console.log('spaced done');
}

// ---------------------------------------------------------------------------
// B. recursive layers: 300 nested positives, 100 negatives
// ---------------------------------------------------------------------------
const r2 = rng(777);
const enc = {
  base64: { op: 'base64_decode', f: (b) => Buffer.from(Buffer.from(b).toString('base64')) },
  hex: { op: 'hex_decode', f: (b) => Buffer.from(Buffer.from(b).toString('hex')) },
  base32: { op: 'base32_decode', f: (b) => { const A = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'; let bits = 0, v = 0, o = ''; for (const x of b) { v = (v << 8) | x; bits += 8; while (bits >= 5) { o += A[(v >>> (bits - 5)) & 31]; bits -= 5; } } if (bits) o += A[(v << (5 - bits)) & 31]; while (o.length % 8) o += '='; return Buffer.from(o); } },
  base58: { op: 'base58_decode', max: 120, f: (b) => { const A = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz'; let n = 0n; for (const x of b) n = n * 256n + BigInt(x); let o = ''; while (n > 0n) { o = A[Number(n % 58n)] + o; n /= 58n; } for (const x of b) { if (x === 0) o = '1' + o; else break; } return Buffer.from(o); } },
  binary: { op: 'binary_decode', max: 300, f: (b) => Buffer.from(Array.from(b, x => x.toString(2).padStart(8, '0')).join(' ')) },
  url: { op: 'url_decode', textOnly: true, f: (b) => Buffer.from(encodeURIComponent(Buffer.from(b).toString('utf8'))) },
  gzip: { op: 'gzip_decompress', f: (b) => zlib.gzipSync(b) },
  zlib: { op: 'deflate_decompress', f: (b) => zlib.deflateSync(b) },
  ascii85: { op: 'ascii85_decode', f: (b) => { let o = '<~'; for (let i = 0; i < b.length; i += 4) { const ch = [b[i], b[i + 1] ?? 0, b[i + 2] ?? 0, b[i + 3] ?? 0]; const k = Math.min(4, b.length - i); let n = ((ch[0] << 24) >>> 0) + (ch[1] << 16) + (ch[2] << 8) + ch[3]; if (n === 0 && k === 4) { o += 'z'; continue; } const d = []; for (let j = 0; j < 5; j++) { d.unshift(String.fromCharCode(33 + (n % 85))); n = Math.floor(n / 85); } o += d.join('').slice(0, k + 1); } return Buffer.from(o + '~>'); } },
};
const ENC_KEYS = Object.keys(enc);
const isText = (b) => { try { const s = new TextDecoder('utf-8', { fatal: true }).decode(b); return !/[\x00-\x08\x0e-\x1f]/.test(s); } catch { return false; } };
function payload(i) {
  const k = i % 4;
  if (k === 0) return { kind: 'text-en', b: Buffer.from(passage(books.en, 60 + (i % 5) * 20, r2)) };
  if (k === 1) return { kind: 'text-pl', b: Buffer.from(passage(books.pl, 60 + (i % 5) * 20, r2)) };
  if (k === 2) return { kind: 'json', b: Buffer.from(JSON.stringify({ id: i, user: 'u' + i, tags: ['a', 'b', 'c'].slice(0, 1 + i % 3), ok: i % 2 === 0, note: passage(books.en, 20, r2) })) };
  const png = Buffer.concat([Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]), crypto.randomBytes(40)]);
  return { kind: 'png-bytes', b: png };
}
const fam = (op) => (op === 'base64_url_decode' ? 'base64_decode' : op);
const lay = { byDepth: {}, exact: 0, recovered: 0, n: 0, ms: [], failures: [] };
for (let i = 0; i < 300; i++) {
  const depth = 1 + (i % 5);
  const p = payload(i);
  let b = p.b; const chain = [];
  for (let d = 0; d < depth; d++) {
    const opts = ENC_KEYS.filter(k => (!enc[k].textOnly || isText(b)) && (!enc[k].max || b.length <= enc[k].max) && !(chain.length && ['gzip', 'zlib'].includes(chain[chain.length - 1]) && ['gzip', 'zlib'].includes(k)));
    const k = opts[Math.floor(r2() * opts.length)];
    const nb = enc[k].f(b);
    if (Buffer.from(nb).equals(Buffer.from(b))) { d--; continue; } // a no-op encoding is not a layer
    b = nb; chain.push(k);
  }
  const want = chain.slice().reverse().map(k => enc[k].op);
  const input = isText(b) ? Buffer.from(b).toString('utf8') : new Uint8Array(b);
  const t0 = now();
  const res = await identifyLayers(input, { budgetMs: 2000 });
  lay.ms.push(now() - t0);
  const got = res.accepted ? res.chain.map(s => s.op) : [];
  const exact = got.length === want.length && got.every((o, j) => fam(o) === fam(want[j]));
  // recovered: decoding the proposed chain ends at the payload (or, for a PNG, at the PNG bytes)
  let rec = false;
  if (res.accepted && res.final) { const fv = res.final.value; rec = Buffer.from(fv.bytes).equals(p.b); }
  lay.n++; if (exact) lay.exact++; if (rec) lay.recovered++;
  const bd = lay.byDepth[depth] = lay.byDepth[depth] || { n: 0, exact: 0, recovered: 0 };
  bd.n++; if (exact) bd.exact++; if (rec) bd.recovered++;
  if (!exact && lay.failures.length < 25) lay.failures.push({ payload: p.kind, want: want.join('>'), got: got.join('>') });
}
const negs = [];
for (let i = 0; i < 20; i++) negs.push({ kind: 'random-bytes', input: new Uint8Array(crypto.randomBytes(16 + i * 37)) });
for (let i = 0; i < 20; i++) negs.push({ kind: 'natural-text', input: passage(i % 2 ? books.pl : books.en, 40 + i * 15, r2) });
const srcFiles = ['src/lib/analysis/detect.js', 'src/lib/ciphers.js', 'src/lib/viewers/registry.js', 'vite.config.js', 'build-lib.js'];
for (let i = 0; i < 20; i++) { const src = fs.readFileSync(new URL('../../' + srcFiles[i % srcFiles.length], import.meta.url), 'utf8').split('\n'); const st = (i * 37) % Math.max(1, src.length - 15); negs.push({ kind: 'code', input: src.slice(st, st + 6 + (i % 10)).join('\n') }); }
for (let i = 0; i < 20; i++) negs.push({ kind: 'json', input: JSON.stringify({ id: i, name: 'item' + i, values: Array.from({ length: i % 6 }, (_, j) => j * i), nested: { a: i % 3 === 0, b: 'x'.repeat(i % 5) } }, null, i % 2 ? 2 : 0) });
const binFiles = ['public/favicon.ico', 'public/favicon.png', 'public/apple-touch-icon.png', 'tests/fixtures/steg_dwt_v3.png', 'tests/fixtures/steg_dct_v2.png', 'public/fonts/Inter-Italic-VariableFont_wght.woff2', 'public/fonts/JetBrainsMono-VariableFont_wght.woff2'];
for (let i = 0; i < 20; i++) { const f = fs.readFileSync(new URL('../../' + binFiles[i % binFiles.length], import.meta.url)); const st = i < 7 ? 0 : (i * 4099) % Math.max(1, f.length - 4096); negs.push({ kind: i < 7 ? 'binary-file' : 'binary-file-slice', input: new Uint8Array(f.subarray(st, st + (i < 7 ? f.length : 2048))) }); }
const negRes = { n: 0, layerFalse: 0, byKind: {}, examples: [] };
for (const ng of negs) {
  const res = await identifyLayers(ng.input, { budgetMs: 2000 });
  const k = negRes.byKind[ng.kind] = negRes.byKind[ng.kind] || { n: 0, falseId: 0 };
  k.n++; negRes.n++;
  if (res.accepted) { k.falseId++; negRes.layerFalse++; if (negRes.examples.length < 10) negRes.examples.push({ kind: ng.kind, chain: res.chain.map(s => s.op).join('>'), final: res.final.kind }); }
}
lay.ms.sort((a, b) => a - b);
// old detector (detect_input) on the nested positives: does it name the outermost layer, and does it name more than one?
R.layers = { positives: { n: lay.n, exactChain: lay.exact, payloadRecovered: lay.recovered, byDepth: lay.byDepth, failures: lay.failures, msMedian: lay.ms[Math.floor(lay.ms.length / 2)], msP95: lay.ms[Math.floor(lay.ms.length * 0.95)], msMax: lay.ms[lay.ms.length - 1] }, negatives: negRes };
console.log('layers done', lay.exact, lay.recovered, 'neg false', negRes.layerFalse);

// ---------------------------------------------------------------------------
// C. hashes (20 formats + 20 hash-looking negatives) and D. modern crypto (60 + 40)
// ---------------------------------------------------------------------------
const rd = (f) => fs.readFileSync(path.join(cdir, f));
const rdt = (f) => rd(f).toString('utf8').trim();
const H = (alg, s, enc = 'hex') => crypto.createHash(alg).update(s).digest(enc);
const b64r = (n) => crypto.randomBytes(n).toString('base64').replace(/=+$/, '');
const hashSamples = [
  ['bcrypt', rdt('h_bcrypt.txt'), /bcrypt/], ['bcrypt', rdt('h_bcrypt12.txt'), /bcrypt/],
  ['sha512crypt', rdt('h_sha512crypt.txt'), /sha512crypt/], ['sha256crypt', rdt('h_sha256crypt.txt'), /sha256crypt/],
  ['md5crypt', rdt('h_md5crypt.txt'), /md5crypt/], ['apr1', rdt('h_apr1.txt'), /apr1/],
  ['argon2id', `$argon2id$v=19$m=65536,t=3,p=4$${b64r(16)}$${b64r(32)}`, /Argon2id/],
  ['django-pbkdf2', `pbkdf2_sha256$600000$${b64r(9)}$${crypto.pbkdf2Sync('pw', 'salt', 1000, 32, 'sha256').toString('base64')}`, /PBKDF2-SHA256/],
  ['ldap-ssha', '{SSHA}' + Buffer.concat([crypto.createHash('sha1').update('pwsalt').digest(), Buffer.from('salt')]).toString('base64'), /SSHA/],
  ['mysql41', '*' + H('sha1', crypto.createHash('sha1').update('pw').digest()).toUpperCase(), /MySQL/],
  ['postgres-md5', 'md5' + H('md5', 'pwuser'), /PostgreSQL/],
  ['phpass', '$P$B' + b64r(24).replace(/[+]/g, '.').slice(0, 30), /phpass/],
  ['md5', H('md5', 'a'), 32], ['sha1', H('sha1', 'a'), 40], ['sha256', H('sha256', 'a'), 64], ['sha512', H('sha512', 'a'), 128],
  ['sha224', H('sha224', 'a'), 56], ['sha384', H('sha384', 'a'), 96], ['ntlm-like', H('md5', Buffer.from('pw', 'utf16le')).toUpperCase(), 32], ['crc32-like', 'cbf43926', 8],
];
const hashNeg = [
  ...Array.from({ length: 5 }, () => ['uuid', crypto.randomUUID()]),
  ['hex-colour', '#a1b2c3'], ['hex-colour', '#FFAA00'], ['hex-colour', 'ff00aa'], ['hex-colour', '#123'],
  ...Array.from({ length: 3 }, (_, i) => ['git-object-id', H('sha1', 'blob ' + i + '\0x')]),
  ...[31, 33, 39, 63].map(n => ['odd-hex', crypto.randomBytes(40).toString('hex').slice(0, n)]),
  ...[15, 16, 32, 20].map(n => ['base64-random', crypto.randomBytes(n).toString('base64')]),
];
const hres = { n: 0, ok: 0, rows: [] };
for (const [name, s, want] of hashSamples) {
  const res = await identify(s);
  const top = res.hypotheses[0];
  let ok = false;
  if (want instanceof RegExp) ok = !!top && top.family === 'password-hash' && want.test(top.label);
  else ok = !!top && top.family === 'digest-length' && top.evidence.length === want && !/^(MD5|SHA)/.test(top.label.split(':')[0]);
  hres.n++; if (ok) hres.ok++;
  hres.rows.push({ name, ok, top: top ? top.label : null, p: top ? top.p : null });
}
const hneg = { n: 0, falseId: 0, lengthFamily: 0, rows: [] };
for (const [name, s] of hashNeg) {
  const res = await identify(s);
  const top = res.hypotheses[0];
  const claim = top && top.family === 'password-hash' && (top.p ?? 0) >= 0.5;
  const fam2 = top && top.family === 'digest-length';
  hneg.n++; if (claim) hneg.falseId++; if (fam2) hneg.lengthFamily++;
  hneg.rows.push({ name, input: s.slice(0, 40), top: top ? top.label : '(none)', p: top ? top.p : null, falseId: !!claim });
}
R.hashes = { positives: hres, negatives: hneg };
console.log('hashes', hres.ok, '/', hres.n, 'neg false', hneg.falseId);

// D. modern crypto
const variants = (f, fam2) => {
  const b = rd(f);
  return [[f + ' (file)', new Uint8Array(b), fam2], [f + ' (hex)', b.toString('hex'), fam2], [f + ' (base64)', b.toString('base64'), fam2]];
};
const cs = [
  ...['rsa1024.pem', 'rsa2048.pem', 'rsa3072.pem', 'rsa1024.pkcs1.pem', 'rsa2048.pkcs1.pem', 'rsa2048.enc.pem', 'rsa2048.pkcs1enc.pem', 'rsa1024.pub.pem', 'rsa2048.pub.pem', 'ecP-256.pem', 'ecP-384.pem', 'ecP-256.sec1.pem', 'ecP-256.pub.pem', 'ecP-384.pub.pem', 'ed25519.pem', 'ed25519.pub.pem', 'x25519.pem'].map(f => [f, rdt(f), ['pkcs8']]),
  ['cert_rsa.pem', rdt('cert_rsa.pem'), ['x509']], ['cert_ec.pem', rdt('cert_ec.pem'), ['x509']], ['csr.pem', rdt('csr.pem'), ['csr']], ['crl.pem', rdt('crl.pem'), ['crl']],
  ['p7.pem', rdt('p7.pem'), ['pkcs7', 'x509-chain']], ['cms_signed.pem', rdt('cms_signed.pem'), ['pkcs7']],
  ...variants('cert_rsa.der', ['x509', 'x509_der']), ...variants('rsa2048.der', ['pkcs8', 'pkcs8_der']), ...variants('rsa2048.pub.der', ['pkcs8', 'spki_der']), ...variants('csr.der', ['csr', 'csr_der']), ...variants('crl.der', ['crl', 'crl_der']), ...variants('p7.der', ['pkcs7', 'x509-chain', 'pkcs7_der']), ...variants('p12.p12', ['pkcs12']),
  ...['ssh_ed25519', 'ssh_rsa', 'ssh_ecdsa', 'ssh_ed25519_enc'].map(f => [f, rdt(f), ['openssh-private-key']]),
  ...['ssh_ed25519.pub', 'ssh_rsa.pub', 'ssh_ecdsa.pub'].map(f => [f, rdt(f), ['ssh-key', 'authorized-keys']]),
  ...['pgp_pub.asc', 'pgp_sec.asc', 'pgp_sec_enc.asc', 'pgp_msg.asc', 'pgp_sym.asc', 'pgp_clear.asc', 'pgp_sig.asc'].map(f => [f, rdt(f), ['openpgp']]),
  ['pgp_pub.gpg', new Uint8Array(rd('pgp_pub.gpg')), ['openpgp', 'pgp_binary']], ['pgp_msg.gpg', new Uint8Array(rd('pgp_msg.gpg')), ['openpgp', 'pgp_binary']],
  ['jwt_hs256', rdt('jwt_hs256.txt'), ['jwt']], ['jwt_rs256', rdt('jwt_rs256.txt'), ['jwt']], ['jwe_dir', rdt('jwe_dir.txt'), ['jwe']],
  ['jwk_rsa_pub', rdt('jwk_rsa_pub.json'), ['jwks']], ['jwk_rsa_priv', rdt('jwk_rsa_priv.json'), ['jwks']], ['jwks', rdt('jwks.json'), ['jwks']], ['jwk_oct', rdt('jwk_oct.json'), ['jwks']],
  ['enc.bin', new Uint8Array(rd('enc.bin')), ['openssl_enc']], ['enc.b64', rdt('enc.b64'), ['openssl_enc']], ['enc2.bin', new Uint8Array(rd('enc2.bin')), ['openssl_enc']],
  ['opaque_ecb_repeat', new Uint8Array(rd('opaque_ecb_repeat.bin')), ['opaque']], ['opaque_cbc', new Uint8Array(rd('opaque_cbc.bin')), ['opaque']], ['opaque_gcm', new Uint8Array(rd('opaque_gcm.bin')), ['opaque']], ['opaque_chacha', new Uint8Array(rd('opaque_chacha.bin')), ['opaque']],
];
const cres = { n: 0, ok: 0, rows: [], ms: [] };
for (const [name, input, want] of cs) {
  const t0 = now();
  const res = await identify(input);
  cres.ms.push(now() - t0);
  const top = res.hypotheses[0];
  const ok = !!top && want.includes(top.family);
  cres.n++; if (ok) cres.ok++;
  cres.rows.push({ name, ok, top: top ? `${top.family}: ${top.label}` : '(none)', p: top ? top.p : null });
}
const cneg = [];
for (let i = 0; i < 10; i++) cneg.push(['random-bytes', new Uint8Array(crypto.randomBytes(24 + i * 50))]);
for (let i = 0; i < 5; i++) cneg.push(['natural-text', passage(i % 2 ? books.pl : books.en, 80, r2)]);
for (let i = 0; i < 5; i++) cneg.push(['json', JSON.stringify({ alg: i % 2 ? 'none' : 'fast', kid: 'k' + i, data: [i, i * 2], kty: i === 4 ? undefined : 'n/a' })]);
['1.2.3', 'www.example.com', 'v10.4.12-beta.3', 'api.service.internal.example.org', 'a.b.c'].forEach(s => cneg.push(['dotted-string', s]));
['To install it, paste the -----BEGIN CERTIFICATE----- block into the field.', 'The key must start with BEGIN PRIVATE KEY and end with END PRIVATE KEY.', 'eyJ is how base64 JSON starts, e.g. in tokens.'].forEach(s => cneg.push(['prose-about-crypto', s]));
for (let i = 0; i < 4; i++) cneg.push(['base64-of-text', Buffer.from(passage(books.en, 40, r2)).toString('base64')]);
for (let i = 0; i < 4; i++) cneg.push(['hex-random-20', crypto.randomBytes(20).toString('hex')]);
for (let i = 0; i < 4; i++) cneg.push(['uuid', crypto.randomUUID()]);
const cnegRes = { n: 0, falseId: 0, opaque: 0, lengthFamily: 0, rows: [] };
for (const [name, input] of cneg) {
  const res = await identify(input);
  const top = res.hypotheses[0];
  const claim = !!top && (top.head === 'crypto' || top.family === 'password-hash') && (top.p ?? 0) >= 0.5;
  cnegRes.n++; if (claim) cnegRes.falseId++; if (top && top.head === 'opaque') cnegRes.opaque++; if (top && top.family === 'digest-length') cnegRes.lengthFamily++;
  cnegRes.rows.push({ name, top: top ? `${top.head}/${top.family}: ${top.label}` : '(none)', p: top ? top.p : null, falseId: claim });
}
cres.ms.sort((a, b) => a - b);
R.modern = { positives: { n: cres.n, ok: cres.ok, rows: cres.rows, msMedian: cres.ms[Math.floor(cres.ms.length / 2)], msP95: cres.ms[Math.floor(cres.ms.length * 0.95)] }, negatives: cnegRes };
console.log('modern', cres.ok, '/', cres.n, 'neg false', cnegRes.falseId);

// E. old detect_input on nested samples: outermost only?
{
  let outer = 0, more = 0, n = 0;
  const r3 = rng(99);
  for (let i = 0; i < 50; i++) {
    let b = Buffer.from(passage(books.en, 80, r3)); const ch = [];
    for (let d = 0; d < 3; d++) { const k = ['base64', 'hex', 'gzip'][Math.floor(r3() * 3)]; if (ch.length && ch[ch.length - 1] === 'gzip' && k === 'gzip') { d--; continue; } b = enc[k].f(b); ch.push(k); }
    const input = isText(b) ? b.toString('utf8') : b.toString('hex');
    const rep = detectInput(input, isText(b) ? 'auto' : 'hex').report;
    n++;
    const named = ['Base64', 'Hexadecimal', 'gzip'].filter(x => rep.includes(x)).length;
    if (rep.includes({ base64: 'Base64', hex: 'Hexadecimal', gzip: 'gzip' }[ch[2]])) outer++;
    if (named >= 2) more++;
  }
  R.oldDetectNested = { n, namesOutermost: outer, namesTwoOrMoreFamilies: more };
}
fs.writeFileSync(outPath, JSON.stringify(R, null, 1));
console.log('written', outPath);
