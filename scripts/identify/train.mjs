// Trains the classical-cipher head (small MLP, pure JS) and writes
// src/lib/analysis/identify/model.js.
// Usage: nice node scripts/identify/train.mjs <corpusDir> <cacheDir> [perClass=2500]
// Deterministic: fixed seeds for data generation, initialisation and shuffling.
import fs from 'node:fs';
import path from 'node:path';
import { loadBooks, rng } from './corpus.mjs';
import { generate, CLASSES } from './gen.mjs';
import { computeFeatures, FEATURE_NAMES } from '../../src/lib/analysis/identify/features.js';

const [dir, cache, perArg] = process.argv.slice(2);
if (!dir || !cache) { console.error('usage: train.mjs <corpusDir> <cacheDir> [perClass]'); process.exit(1); }
const PER = Number(perArg || 2500);
fs.mkdirSync(cache, { recursive: true });

export function buildSet(split, per, seed, lengths) {
  const books = { en: loadBooks(dir, 'en', split), pl: loadBooks(dir, 'pl', split) };
  const r = rng(seed);
  const X = [], Y = [], meta = [];
  for (let ci = 0; ci < CLASSES.length; ci++) {
    const cls = CLASSES[ci];
    for (const lang of ['en', 'pl']) {
      if ((cls === 'plain_en' && lang === 'pl') || (cls === 'plain_pl' && lang === 'en')) continue;
      const count = cls.startsWith('plain') ? per * 2 : per;
      for (let i = 0; i < count; i++) {
        const n = lengths ? lengths[i % lengths.length] : Math.round(Math.exp(Math.log(12) + r() * (Math.log(1500) - Math.log(12))));
        const s = generate(cls, lang, n, books, r);
        const f = computeFeatures(s.text);
        X.push(f.x); Y.push(ci); meta.push({ lang, sub: s.sub, n, letters: f.stats.letters });
      }
    }
  }
  return { X, Y, meta };
}

function cached(name, fn) {
  const p = path.join(cache, name + '.json');
  if (fs.existsSync(p)) return JSON.parse(fs.readFileSync(p, 'utf8'));
  const t0 = Date.now(); const v = fn();
  fs.writeFileSync(p, JSON.stringify(v));
  console.log(`built ${name}: ${v.X.length} samples in ${((Date.now() - t0) / 1000).toFixed(1)} s`);
  return v;
}

const train = cached(`train_${PER}`, () => buildSet('train', PER, 1001));
const val = cached(`val_${Math.round(PER / 5)}`, () => buildSet('val', Math.round(PER / 5), 2002));

const D = train.X[0].length, K = CLASSES.length, H = 64;
if (D !== FEATURE_NAMES.length) throw new Error(`feature length ${D} != names ${FEATURE_NAMES.length}`);
const mean = new Float64Array(D), std = new Float64Array(D);
for (const x of train.X) for (let j = 0; j < D; j++) mean[j] += x[j] / train.X.length;
for (const x of train.X) for (let j = 0; j < D; j++) std[j] += (x[j] - mean[j]) ** 2 / train.X.length;
for (let j = 0; j < D; j++) std[j] = Math.sqrt(std[j]) || 1;
const norm = (x) => x.map((v, j) => (v - mean[j]) / std[j]);
const Xt = train.X.map(norm), Xv = val.X.map(norm);

const r = rng(7);
const gauss = () => { const u = r() || 1e-9, v = r(); return Math.sqrt(-2 * Math.log(u)) * Math.cos(2 * Math.PI * v); };
const W1 = Float64Array.from({ length: H * D }, () => gauss() * Math.sqrt(1 / D));
const b1 = new Float64Array(H);
const W2 = Float64Array.from({ length: K * H }, () => gauss() * Math.sqrt(1 / H));
const b2 = new Float64Array(K);
const params = [W1, b1, W2, b2];
const m1 = params.map(p => new Float64Array(p.length)), v1 = params.map(p => new Float64Array(p.length));
const grads = params.map(p => new Float64Array(p.length));

function forward(x, h, o) {
  for (let i = 0; i < H; i++) { let s = b1[i]; const off = i * D; for (let j = 0; j < D; j++) s += W1[off + j] * x[j]; h[i] = Math.tanh(s); }
  let mx = -Infinity;
  for (let k = 0; k < K; k++) { let s = b2[k]; const off = k * H; for (let i = 0; i < H; i++) s += W2[off + i] * h[i]; o[k] = s; if (s > mx) mx = s; }
  return mx;
}
function softmax(o, T = 1) { let mx = -Infinity; for (const v of o) mx = Math.max(mx, v / T); const e = o.map(v => Math.exp(v / T - mx)); const s = e.reduce((a, b) => a + b, 0); return e.map(v => v / s); }

const EPOCHS = 45, BATCH = 64, L2 = 1e-4;
let lr = 0.003, step = 0;
const h = new Float64Array(H), o = new Float64Array(K), dh = new Float64Array(H);
const idx = Array.from(Xt.keys());
function evalSet(X, Y, T = 1) {
  let nll = 0, ok = 0;
  for (let i = 0; i < X.length; i++) { forward(X[i], h, o); const p = softmax(Array.from(o), T); nll -= Math.log(Math.max(p[Y[i]], 1e-12)); if (p.indexOf(Math.max(...p)) === Y[i]) ok++; }
  return { nll: nll / X.length, acc: ok / X.length };
}
for (let ep = 0; ep < EPOCHS; ep++) {
  for (let i = idx.length - 1; i > 0; i--) { const j = Math.floor(r() * (i + 1)); [idx[i], idx[j]] = [idx[j], idx[i]]; }
  for (let bs = 0; bs < idx.length; bs += BATCH) {
    for (const g of grads) g.fill(0);
    const be = Math.min(idx.length, bs + BATCH);
    for (let t = bs; t < be; t++) {
      const x = Xt[idx[t]], y = train.Y[idx[t]];
      forward(x, h, o);
      const p = softmax(Array.from(o));
      dh.fill(0);
      for (let k = 0; k < K; k++) {
        const d = p[k] - (k === y ? 1 : 0);
        grads[3][k] += d; const off = k * H;
        for (let i = 0; i < H; i++) { grads[2][off + i] += d * h[i]; dh[i] += d * W2[off + i]; }
      }
      for (let i = 0; i < H; i++) {
        const d = dh[i] * (1 - h[i] * h[i]); grads[1][i] += d; const off = i * D;
        for (let j = 0; j < D; j++) grads[0][off + j] += d * x[j];
      }
    }
    step++;
    const nb = be - bs;
    for (let pi = 0; pi < params.length; pi++) {
      const P = params[pi], G = grads[pi], M = m1[pi], V = v1[pi];
      for (let q = 0; q < P.length; q++) {
        const g = G[q] / nb + (pi % 2 === 0 ? L2 * P[q] : 0);
        M[q] = 0.9 * M[q] + 0.1 * g; V[q] = 0.999 * V[q] + 0.001 * g * g;
        const mh = M[q] / (1 - 0.9 ** step), vh = V[q] / (1 - 0.999 ** step);
        P[q] -= lr * mh / (Math.sqrt(vh) + 1e-8);
      }
    }
  }
  if (ep === 25 || ep === 38) lr *= 0.3;
  if (ep % 5 === 4 || ep === EPOCHS - 1) { const tv = evalSet(Xv, val.Y); console.log(`epoch ${ep + 1} val nll ${tv.nll.toFixed(4)} acc ${tv.acc.toFixed(4)}`); }
}
// Temperature scaling on the validation books (held out from training).
let bestT = 1, bestNll = Infinity;
for (let T = 0.5; T <= 3.0001; T += 0.05) { const e = evalSet(Xv, val.Y, T); if (e.nll < bestNll) { bestNll = e.nll; bestT = +T.toFixed(2); } }
console.log('temperature', bestT, 'val nll', bestNll.toFixed(4), 'train acc', evalSet(Xt, train.Y).acc.toFixed(4));

const r5 = (a) => Array.from(a, v => +v.toFixed(5));
const out = `// GENERATED by scripts/identify/train.mjs - do not edit.
// Classical-cipher head: ${D} features -> ${H} tanh -> ${K} softmax, temperature-calibrated.
// Trained on ciphertexts made with this repo's own cipher operations from
// public-domain English and Polish books (see scripts/identify/corpus.mjs).
export const MODEL = ${JSON.stringify({ classes: CLASSES, features: FEATURE_NAMES, D, H, K, T: bestT, mean: r5(mean), std: r5(std), W1: r5(W1), b1: r5(b1), W2: r5(W2), b2: r5(b2) })};
`;
fs.writeFileSync(new URL('../../src/lib/analysis/identify/model.js', import.meta.url), out);
console.log('model bytes', out.length);
