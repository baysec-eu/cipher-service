// 7-Zip listing (no extraction): signature header, next header, and the entry
// list. LZMA / LZMA2-compressed headers (the 7-Zip default) are decoded; an
// AES-encrypted header hides the names and is reported as such.

import { lzmaAloneDecompress, lzma2Decompress } from '../../../lib/compress/lzma.js';

const CODERS = {
  '00': 'Copy', '03': 'Delta', '04': 'BCJ x86', '21': 'LZMA2', '030101': 'LZMA', '03030103': 'BCJ x86', '0303011b': 'BCJ2',
  '03030205': 'PPC', '03030401': 'IA64', '03030501': 'ARM', '03030701': 'ARMT', '03030805': 'SPARC', '030401': 'PPMd',
  '040108': 'Deflate', '040109': 'Deflate64', '040202': 'BZip2', '06f10701': 'AES-256', '0a': 'ARM64', '0b': 'RISC-V',
};
const hex = (a) => Array.from(a, (x) => x.toString(16).padStart(2, '0')).join('');

class R {
  constructor(b, p = 0, end = b.length) { this.b = b; this.p = p; this.end = end; }
  byte() { if (this.p >= this.end) throw new Error('header ends early'); return this.b[this.p++]; }
  bytes(n) { if (this.p + n > this.end) throw new Error('header ends early'); const v = this.b.subarray(this.p, this.p + n); this.p += n; return v; }
  num() { // 7z variable-length number
    const first = this.byte();
    let mask = 0x80, v = 0;
    for (let i = 0; i < 8; i++) {
      if ((first & mask) === 0) { const hi = first & (mask - 1); return v + hi * 2 ** (8 * i); }
      v += this.byte() * 2 ** (8 * i);
      mask >>= 1;
    }
    return v;
  }
  bits(n) { const out = []; let cur = 0, m = 0; for (let i = 0; i < n; i++) { if (m === 0) { cur = this.byte(); m = 0x80; } out.push(!!(cur & m)); m >>= 1; } return out; }
  defined(n) { const all = this.byte(); return all ? new Array(n).fill(true) : this.bits(n); }
}

function digests(r, n) { const def = r.defined(n); for (let i = 0; i < n; i++) if (def[i]) r.bytes(4); }

function folder(r) {
  const nc = r.num();
  const coders = [];
  let totalOut = 0, totalIn = 0;
  for (let i = 0; i < nc; i++) {
    const flag = r.byte();
    const id = hex(r.bytes(flag & 0x0f));
    let nIn = 1, nOut = 1;
    if (flag & 0x10) { nIn = r.num(); nOut = r.num(); }
    let props = null;
    if (flag & 0x20) props = r.bytes(r.num());
    coders.push({ id, name: CODERS[id] || `coder ${id}`, props, nIn, nOut });
    totalOut += nOut; totalIn += nIn;
  }
  const binds = [];
  for (let i = 0; i < totalOut - 1; i++) binds.push({ inIndex: r.num(), outIndex: r.num() });
  const nPacked = totalIn - binds.length;
  if (nPacked > 1) for (let i = 0; i < nPacked; i++) r.num();
  return { coders, binds, totalOut };
}

function streamsInfo(r) {
  const s = { packPos: 0, packSizes: [], folders: [], unpack: [], streamsPerFolder: null, sizes: null };
  for (;;) {
    const id = r.byte();
    if (id === 0) break;
    if (id === 6) {
      s.packPos = r.num();
      const n = r.num();
      for (;;) { const t = r.byte(); if (t === 0) break; if (t === 9) for (let i = 0; i < n; i++) s.packSizes.push(r.num()); else if (t === 10) digests(r, n); else throw new Error(`pack info property ${t}`); }
    } else if (id === 7) {
      if (r.byte() !== 11) throw new Error('folder list expected');
      const nf = r.num();
      if (r.byte() !== 0) throw new Error('external folder list is not supported');
      for (let i = 0; i < nf; i++) s.folders.push(folder(r));
      if (r.byte() !== 12) throw new Error('coder unpack sizes expected');
      for (const f of s.folders) { f.sizes = []; for (let i = 0; i < f.totalOut; i++) f.sizes.push(r.num()); const bound = new Set(f.binds.map((x) => x.outIndex)); const main = f.sizes.findIndex((_, i) => !bound.has(i)); f.unpackSize = f.sizes[main < 0 ? f.sizes.length - 1 : main]; }
      for (;;) { const t = r.byte(); if (t === 0) break; if (t === 10) digests(r, nf); else throw new Error(`unpack info property ${t}`); }
    } else if (id === 8) {
      s.streamsPerFolder = s.folders.map(() => 1);
      let t = r.byte();
      if (t === 13) { s.streamsPerFolder = s.folders.map(() => r.num()); t = r.byte(); }
      s.sizes = [];
      if (t === 9) {
        s.folders.forEach((f, i) => { const n = s.streamsPerFolder[i]; if (!n) return; let sum = 0; for (let k = 0; k < n - 1; k++) { const v = r.num(); s.sizes.push(v); sum += v; } s.sizes.push(f.unpackSize - sum); });
        t = r.byte();
      } else s.folders.forEach((f, i) => { if (s.streamsPerFolder[i]) s.sizes.push(f.unpackSize); });
      while (t !== 0) { if (t === 10) { const n = s.streamsPerFolder.reduce((a, x) => a + x, 0); digests(r, n); } else throw new Error(`substreams property ${t}`); t = r.byte(); }
    } else throw new Error(`streams info property ${id}`);
  }
  if (!s.sizes) { s.streamsPerFolder = s.folders.map(() => 1); s.sizes = s.folders.map((f) => f.unpackSize); }
  return s;
}

function filesInfo(r) {
  const n = r.num();
  const files = Array.from({ length: n }, () => ({}));
  let empty = new Array(n).fill(false), emptyFile = [];
  for (;;) {
    const type = r.num();
    if (type === 0) break;
    const size = r.num();
    const end = r.p + size;
    if (type === 14) empty = r.bits(n);
    else if (type === 15) emptyFile = r.bits(empty.filter(Boolean).length);
    else if (type === 17) {
      if (r.byte() !== 0) throw new Error('external names are not supported');
      const raw = r.bytes(end - r.p);
      const names = new TextDecoder('utf-16le').decode(raw).split('\0');
      for (let i = 0; i < n; i++) files[i].path = names[i] || '';
    } else if (type === 20 || type === 18 || type === 19) {
      const def = r.defined(n);
      if (r.byte() !== 0) throw new Error('external times are not supported');
      for (let i = 0; i < n; i++) if (def[i]) { const v = r.bytes(8); const ft = new DataView(v.buffer, v.byteOffset, 8).getBigUint64(0, true); if (type === 20 && ft) files[i].mtime = new Date(Number(ft / 10000n - 11644473600000n)).toISOString().replace('T', ' ').replace(/\.\d+Z$/, ' UTC'); }
    } else if (type === 21) {
      const def = r.defined(n);
      if (r.byte() !== 0) throw new Error('external attributes are not supported');
      for (let i = 0; i < n; i++) if (def[i]) { const v = r.bytes(4); files[i].attributes = v[0] | (v[1] << 8) | (v[2] << 16) | (v[3] << 24); }
    }
    r.p = end;
  }
  let ei = 0;
  files.forEach((f, i) => { f.empty = empty[i]; if (empty[i]) { f.emptyFile = !!emptyFile[ei]; ei++; f.isDir = !f.emptyFile || ((f.attributes || 0) & 0x10) !== 0; } });
  return files;
}

function decodeFolder(b, s, which) {
  const f = s.folders[which];
  const c = f.coders[0];
  const start = 32 + s.packPos;
  const packed = b.subarray(start, start + (s.packSizes[0] || 0));
  if (f.coders.some((x) => x.id === '06f10701')) return { encrypted: true, method: f.coders.map((x) => x.name).join(' + ') };
  if (f.coders.length !== 1) return { unsupported: `header coders ${f.coders.map((x) => x.name).join(' + ')}` };
  if (c.id === '030101') {
    const alone = new Uint8Array(13 + packed.length);
    alone.set(c.props.subarray(0, 5), 0);
    new DataView(alone.buffer).setUint32(5, f.unpackSize >>> 0, true);
    new DataView(alone.buffer).setUint32(9, Math.floor(f.unpackSize / 2 ** 32), true);
    alone.set(packed, 13);
    const x = lzmaAloneDecompress(alone, { maxOutput: f.unpackSize + 16 });
    return { data: x && x.data ? x.data : x, method: 'LZMA' };
  }
  if (c.id === '21') { const x = lzma2Decompress(packed, { maxOutput: f.unpackSize + 16 }); return { data: x && x.data ? x.data : x, method: 'LZMA2' }; }
  if (c.id === '00') return { data: packed, method: 'Copy' };
  return { unsupported: `header coder ${c.name}` };
}

/** List a 7z archive. Never throws: problems end up in `error` / `unsupported`. */
export function list7z(b) {
  const out = { kind: '7z', label: '7-Zip archive', entries: [], warnings: [] };
  if (b.length < 32 || b[0] !== 0x37 || b[1] !== 0x7a || b[2] !== 0xbc || b[3] !== 0xaf) { out.error = 'not a 7z archive'; return out; }
  out.version = `${b[6]}.${b[7]}`;
  const dv = new DataView(b.buffer, b.byteOffset, b.length);
  const nhOff = Number(dv.getBigUint64(12, true)), nhSize = Number(dv.getBigUint64(20, true));
  out.nextHeader = { offset: 32 + nhOff, size: nhSize };
  if (32 + nhOff + nhSize > b.length) { out.error = `next header at 0x${(32 + nhOff).toString(16)} (${nhSize} bytes) is past the end of the file: truncated archive`; return out; }
  try {
    let hb = b.subarray(32 + nhOff, 32 + nhOff + nhSize);
    let r = new R(hb);
    let id = r.byte();
    out.headerEncoding = 'plain';
    if (id === 23) {
      const s = streamsInfo(r);
      const d = decodeFolder(b, s, 0);
      out.headerEncoding = d.method || 'unknown';
      if (d.encrypted) { out.headerEncrypted = true; out.unsupported = 'The header is encrypted (AES-256): file names and sizes are hidden without the password.'; return out; }
      if (d.unsupported) { out.unsupported = `The header uses ${d.unsupported}, which this reader does not decode.`; return out; }
      hb = d.data; r = new R(hb); id = r.byte();
    }
    if (id !== 1) throw new Error(`unexpected header id ${id}`);
    let streams = null, files = [];
    for (;;) {
      const t = r.byte();
      if (t === 0) break;
      if (t === 2) { for (;;) { const pt = r.byte(); if (pt === 0) break; r.bytes(r.num()); } }
      else if (t === 3) streamsInfo(r);
      else if (t === 4) streams = streamsInfo(r);
      else if (t === 5) files = filesInfo(r);
      else throw new Error(`header property ${t}`);
    }
    // map non-empty files to substreams and their folder's coders
    let si = 0, fi = 0, left = streams && streams.streamsPerFolder ? streams.streamsPerFolder[0] : 0;
    const folders = streams ? streams.folders : [];
    files.forEach((f, i) => {
      const e = { index: i, path: f.path, name: (f.path || '').split(/[\\/]/).pop(), isDir: !!f.isDir, mtime: f.mtime || null, size: 0, csize: null, supported: false, encrypted: false, encryption: '', methodName: '', pathWarnings: [], flags: 0 };
      if (!f.empty && streams) {
        while (fi < folders.length && left === 0) { fi++; left = streams.streamsPerFolder[fi] || 0; }
        const fo = folders[fi];
        e.size = streams.sizes[si++] || 0;
        left--;
        if (fo) { e.methodName = fo.coders.map((c) => c.name).join(' + '); e.encrypted = fo.coders.some((c) => c.id === '06f10701'); e.encryption = e.encrypted ? 'AES-256' : ''; }
      }
      e.note = e.isDir ? '' : 'extraction of 7z entries is not supported';
      if (/(^|[\\/])\.\.([\\/]|$)/.test(e.path)) e.pathWarnings.push('path traversal (..)');
      if (/^([\\/]|[A-Za-z]:)/.test(e.path)) e.pathWarnings.push('absolute path');
      out.entries.push(e);
    });
    out.unsupported = 'Listing only: extracting 7z entries is not supported.';
  } catch (e) {
    out.error = `7z header could not be read: ${e.message}`;
  }
  return out;
}
