// Byte-level analysis worker for the Steganography view. Holds one file's bytes
// (posted once) and runs whole-buffer jobs in chunks, posting progress, so the
// main thread never touches more than slices of a large file.
import './stegoWorkerDevGuard.js';
import '../polyfills.js';
import { carveScanBytes, stringsFromBytes, entropyBlocks } from '../lib/forensics/forensicsOps.js';
import { appendExtractBytes } from '../lib/steganography/appendedData.js';
import { findContainerEnd } from '../lib/stegformats/trailing.js';
import { mediaStructure } from '../lib/stegformats/containers.js';

let BYTES = new Uint8Array(0);
let cancelled = new Set();
const MB = 1048576;
const tick = () => new Promise((r) => setTimeout(r, 0));

async function carve(id) {
  const b = BYTES;
  const win = 64 * MB, overlap = 4 * MB;
  const hits = new Map();
  for (let start = 0; start < b.length; start += win) {
    if (cancelled.has(id)) return null;
    const end = Math.min(b.length, start + win + overlap);
    for (const h of carveScanBytes(b.subarray(start, end))) {
      const off = h.offset + start;
      if (off >= start + win && end < b.length) continue; // belongs to the next window
      if (!hits.has(off)) hits.set(off, { ...h, offset: off });
    }
    postMessage({ id, progress: { done: Math.min(b.length, start + win), total: b.length, label: 'Scanning for file signatures' } });
    await tick();
  }
  return [...hits.values()].sort((a, c) => a.offset - c.offset);
}

// Notable anywhere in the file even when the full list is capped: flag formats and long runs.
const NOTABLE = /\{[^{}\s]{2,120}\}|-----BEGIN|https?:\/\//;
async function strings(id, minLen, enc) {
  const b = BYTES;
  const out = [], notable = [];
  const chunk = 8 * MB, LIMIT = 200000, NLIMIT = 20000;
  let start = 0;
  while (start < b.length) {
    if (cancelled.has(id)) return null;
    let end = Math.min(b.length, start + chunk);
    // Split on a non-printable byte so no string is cut in two.
    if (end < b.length) { let e = end; while (e < b.length && e < end + 65536 && b[e] >= 0x20 && b[e] < 0x7f) e++; end = e; }
    for (const s of stringsFromBytes(b.subarray(start, end), minLen, enc)) {
      const r = { ...s, offset: s.offset + start };
      if (out.length < LIMIT) out.push(r);
      if (notable.length < NLIMIT && (s.text.length >= 16 || NOTABLE.test(s.text))) notable.push(r);
    }
    postMessage({ id, progress: { done: end, total: b.length, label: 'Extracting strings' } });
    start = end;
    await tick();
  }
  return { list: out, notable, truncated: out.length >= LIMIT };
}

async function entropy(id, blockSize) {
  const b = BYTES;
  const bs = Math.max(16, blockSize | 0);
  const chunk = Math.max(bs, Math.floor((16 * MB) / bs) * bs);
  const parts = [];
  for (let s = 0; s < b.length; s += chunk) {
    if (cancelled.has(id)) return null;
    parts.push(entropyBlocks(b.subarray(s, Math.min(b.length, s + chunk)), bs));
    postMessage({ id, progress: { done: Math.min(b.length, s + chunk), total: b.length, label: 'Computing entropy per block' } });
    await tick();
  }
  // Merge: blocks and overall entropy (byte histogram across chunks).
  const n = parts.reduce((a, p) => a + p.blocks.length, 0);
  const blocks = new Float32Array(n);
  let o = 0; for (const p of parts) { blocks.set(p.blocks, o); o += p.blocks.length; }
  const freq = new Float64Array(256); for (let i = 0; i < b.length; i++) freq[b[i]]++;
  let overall = 0; for (const f of freq) if (f) { const q = f / b.length; overall -= q * Math.log2(q); }
  return { ...parts[0], blocks, blockSize: bs, overall, nBlocks: n, size: b.length };
}

async function appended(id) {
  const b = BYTES;
  let own = null;
  try { own = appendExtractBytes(b); } catch (e) { own = null; }
  postMessage({ id, progress: { done: 1, total: 3, label: 'Finding the container end' } });
  await tick();
  const e = findContainerEnd(b);
  let trailing = e && e.end < b.length ? { offset: e.end, length: b.length - e.end } : null;
  let how = e ? e.how : '';
  if (!e) {
    postMessage({ id, progress: { done: 2, total: 3, label: 'Scanning signatures' } });
    const hits = carveScanBytes(b.length > 64 * MB ? b.subarray(0, 64 * MB) : b);
    const primary = hits.find((h) => h.offset === 0 && h.length != null);
    if (primary && primary.length < b.length) { trailing = { offset: primary.length, length: b.length - primary.length }; how = `${primary.type} end signature`; }
    else how = primary ? `${primary.type} end signature` : 'no recognised container at offset 0';
  }
  return { own, trailing, how, format: e ? e.format : null };
}

let LOADING = null; // pending read of a posted Blob
self.onmessage = async (e) => {
  const m = e.data;
  if (m.type === 'load') { BYTES = m.blob ? null : m.bytes; cancelled = new Set(); if (m.blob) { LOADING = m.blob.arrayBuffer().then((ab) => { BYTES = new Uint8Array(ab); LOADING = null; }); } return; }
  if (LOADING) await LOADING;
  if (m.type === 'cancel') { cancelled.add(m.id); return; }
  try {
    let result;
    if (m.type === 'carve') result = await carve(m.id);
    else if (m.type === 'strings') result = await strings(m.id, m.minLen, m.enc);
    else if (m.type === 'entropy') result = await entropy(m.id, m.blockSize);
    else if (m.type === 'appended') result = await appended(m.id);
    else if (m.type === 'media') result = mediaStructure(BYTES) || { unrecognised: true };
    else throw new Error(`unknown job ${m.type}`);
    postMessage({ id: m.id, done: true, result, cancelled: result == null });
  } catch (err) {
    postMessage({ id: m.id, done: true, error: (err && err.message) || String(err) });
  }
};
