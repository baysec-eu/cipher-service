// Decompression-bomb guard for the pipeline's decompressors (gzip, zlib,
// zstd, ZIP entries). The stream is inflated in slices and counted; past the
// cap it stops, so a tiny input can never allocate gigabytes. With keep=true
// the first `cap` bytes are returned (the "first N MB" option).

import { Gunzip, Unzlib, Inflate, Unzip, UnzipInflate } from 'fflate';
import { Decompress as ZstdDecompress } from 'fzstd';

const STOP = { stop: true };
const SLICE = 1 << 16;

function collect(keep, cap) {
  const st = { size: 0, over: false, parts: keep ? [] : null };
  st.push = (chunk) => {
    if (st.over) return;
    const room = cap - st.size;
    if (chunk.length > room) {
      if (keep && room > 0) st.parts.push(chunk.slice(0, room));
      st.size = cap;
      st.over = true;
      throw STOP;
    }
    st.size += chunk.length;
    if (keep) st.parts.push(chunk.slice());
  };
  st.bytes = () => {
    if (!keep) return null;
    const out = new Uint8Array(st.parts.reduce((a, p) => a + p.length, 0));
    let o = 0;
    for (const p of st.parts) { out.set(p, o); o += p.length; }
    return out;
  };
  return st;
}

function pump(stream, bytes) {
  for (let i = 0; i < bytes.length; i += SLICE) stream.push(bytes.subarray(i, i + SLICE), i + SLICE >= bytes.length);
  if (!bytes.length) stream.push(new Uint8Array(0), true);
}

/** Run a streaming decoder; returns { over, size, bytes } or null when the data does not decode. */
function runStream(make, bytes, cap, keep) {
  const st = collect(keep, cap);
  try {
    pump(make((chunk) => st.push(chunk)), bytes);
  } catch (e) {
    if (e !== STOP) return null;
  }
  return { over: st.over, size: st.size, bytes: st.bytes() };
}

const gzipStream = (cb) => new Gunzip((chunk) => cb(chunk));
const zlibStream = (cb) => new Unzlib((chunk) => cb(chunk));
const rawStream = (cb) => new Inflate((chunk) => cb(chunk));
const zstdStream = (cb) => new ZstdDecompress((chunk) => cb(chunk));

/**
 * Check (and with keep, truncate) a decompression. kind: 'gzip' | 'deflate' | 'zstd'.
 * Returns null when the input does not decode (the op reports that itself).
 */
export function guardStream(kind, bytes, cap, keep = false) {
  if (kind === 'gzip') return runStream(gzipStream, bytes, cap, keep);
  if (kind === 'zstd') return runStream(zstdStream, bytes, cap, keep);
  return runStream(zlibStream, bytes, cap, keep) || runStream(rawStream, bytes, cap, keep);
}

/**
 * ZIP: every entry is inflated in slices and counted (the op itself inflates
 * all entries). `entryName` (or the first entry) is the one kept with keep.
 * Returns { over, size, name, bytes } or null.
 */
export function guardZip(bytes, cap, entryName = '', keep = false) {
  const want = String(entryName || '').trim();
  let target = null;
  let over = null;
  try {
    const uz = new Unzip();
    uz.register(UnzipInflate);
    uz.onfile = (f) => {
      const isTarget = !target && (!want || f.name === want);
      const st = collect(keep && isTarget, cap);
      const rec = { name: f.name, st };
      if (isTarget) target = rec;
      f.ondata = (err, chunk) => {
        if (err) throw err;
        try { st.push(chunk); } catch (e) {
          if (e !== STOP) throw e;
          if (!over) over = rec;
          f.terminate();
        }
      };
      f.start();
    };
    pump(uz, bytes);
  } catch (e) {
    if (!over) return null;
  }
  if (keep && target) return { over: !!over, size: target.st.size, name: target.name, bytes: target.st.bytes(), entryOver: target.st.over };
  if (over) return { over: true, size: over.st.size, name: over.name, bytes: null };
  return { over: false, size: target ? target.st.size : 0, name: target ? target.name : '', bytes: null };
}
