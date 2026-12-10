/**
 * Container-level plausibility checks used by the structure audit (pure, worker friendly):
 * RIFF chunk walk, ID3 padding, FLAC SEEKTABLE, ZIP-based packages, per-file private
 * high-entropy total, and colour data under fully transparent pixels.
 * Each check returns findings [{ kind (evidence kind, see verdict.js), text, offset, length }].
 */
import pako from 'pako';
import { carveScanBytes } from '../forensics/forensicsOps.js';
import { detectMagic, findFlags, validatePayload } from './sniff.js';
import { EVIDENCE as E } from './verdict.js';

const at = (b, o, s) => { for (let i = 0; i < s.length; i++) if (b[o + i] !== s.charCodeAt(i)) return false; return true; };
const u16le = (b, o) => b[o] | (b[o + 1] << 8);
const u32le = (b, o) => (b[o] | (b[o + 1] << 8) | (b[o + 2] << 16) | (b[o + 3] << 24)) >>> 0;
const u32be = (b, o) => ((b[o] << 24) | (b[o + 1] << 16) | (b[o + 2] << 8) | b[o + 3]) >>> 0;
const latin1 = new TextDecoder('latin1');
const utf8 = new TextDecoder('utf-8');
export function entropy(b, s = 0, e = b.length) {
  const n = e - s; if (n <= 0) return 0;
  const f = new Float64Array(256); for (let i = s; i < e; i++) f[b[i]]++;
  let h = 0; for (const c of f) if (c) { const q = c / n; h -= q * Math.log2(q); } return h;
}
/** Evidence kind for the content of a range whose structural check already failed: a validated file or a
 *  flag inside it is a payload; anything else is the failed check itself. */
export function judgeBytes(d) { return judge(d); }
function judge(d) {
  const h = carveScanBytes(d.length > 8 * 1048576 ? d.subarray(0, 8 * 1048576) : d);
  for (const x of h) if (validatePayload(x.type, d.subarray(x.offset, x.length ? x.offset + x.length : d.length)).ok) return { kind: E.VALIDATED, what: `${x.type} inside` };
  const m = detectMagic(d); if (m && !m.weak && validatePayload(m.name, d).ok) return { kind: E.VALIDATED, what: m.name };
  const s = latin1.decode(d.subarray(0, Math.min(d.length, 1048576)));
  const fl = findFlags(s, 1); if (fl.length) return { kind: E.FLAG, what: `flag-format text ${fl[0]}` };
  let pr = 0; for (let i = 0; i < Math.min(d.length, 4096); i++) { const c = d[i]; if (c === 9 || c === 10 || c === 13 || (c >= 32 && c < 127)) pr++; }
  const p = pr / Math.min(d.length, 4096);
  const sigNote = h.length ? `; ${h[0].type} signature does not validate` : (m && !m.weak ? `; ${m.name} signature does not validate` : '');
  return { kind: E.FAILED, what: (p > 0.9 ? `text: "${s.slice(0, 40).replace(/\s+/g, ' ')}"` : `entropy ${entropy(d).toFixed(2)} bits/byte`) + sigNote };
}
const F = (kind, text, offset, length, extra = {}) => ({ kind, text, offset, length, ...extra });

// ---------------------------------------------------------------------------
// RIFF (WAV / AVI / WebP): every byte inside the declared RIFF size belongs to a chunk
// ---------------------------------------------------------------------------
const FIXED = { fact: [4, 8, 12] };
export function riffCheck(b) {
  if (!at(b, 0, 'RIFF') || b.length < 12) return [];
  const out = [];
  const end = Math.min(b.length, 8 + u32le(b, 4));
  let o = 12;
  while (o + 8 <= end) {
    const id = latin1.decode(b.subarray(o, o + 4)), sz = u32le(b, o + 4);
    if (!/^[\x20-\x7e]{4}$/.test(id) || o + 8 + sz > end + 1) {
      const d = b.subarray(o, end), j = judge(d);
      out.push(F(j.kind, `${end - o} bytes inside the RIFF that are not a chunk (offset ${o}; ${j.what})`, o, end - o));
      return out;
    }
    const want = FIXED[id.trim()];
    if (want && !want.includes(sz)) { const extra = b.subarray(o + 8 + Math.min(...want), Math.min(end, o + 8 + sz)); const j = judge(extra); out.push(F(j.kind, `"${id.trim()}" chunk is ${sz} bytes (the format defines ${want.join(' / ')}); extra bytes: ${j.what}`, o, 8 + sz)); }
    if (sz & 1 && o + 8 + sz < end && b[o + 8 + sz] !== 0) out.push(F(E.FAILED, `pad byte after the odd-sized "${id.trim()}" chunk is ${b[o + 8 + sz]}, not 0`, o + 8 + sz, 1));
    o += 8 + sz + (sz & 1);
  }
  if (o < end && end - o > 1) { const d = b.subarray(o, end), j = judge(d); out.push(F(j.kind, `${end - o} bytes at the end of the RIFF are not a chunk (${j.what})`, o, end - o)); }
  return out;
}

// ---------------------------------------------------------------------------
// ID3v2 padding must be zeros (any ID3 tag at the start, or inside WAV / AIFF chunks via base)
// ---------------------------------------------------------------------------
export function id3PaddingCheck(b, base = 0) {
  if (!at(b, 0, 'ID3') || b.length < 10) return [];
  const ss = (o) => ((b[o] & 127) << 21) | ((b[o + 1] & 127) << 14) | ((b[o + 2] & 127) << 7) | (b[o + 3] & 127);
  const major = b[3], end = Math.min(b.length, 10 + ss(6));
  let o = 10;
  if (b[5] & 0x40) o += major === 4 ? ss(10) : u32be(b, 10) + 4;
  const hl = major === 2 ? 6 : 10;
  while (o + hl <= end) {
    if (b[o] === 0) break;
    const id = latin1.decode(b.subarray(o, o + (major === 2 ? 3 : 4)));
    if (!/^[A-Z0-9]{3,4}$/.test(id)) break;
    const fs = major === 2 ? (b[o + 3] << 16) | (b[o + 4] << 8) | b[o + 5] : major === 4 ? ss(o + 4) : u32be(b, o + 4);
    if (o + hl + fs > end) break;
    o += hl + fs;
  }
  let nz = 0; for (let i = o; i < end; i++) if (b[i]) nz++;
  if (!nz) return [];
  const d = b.subarray(o, end), j = judge(d);
  return [F(j.kind, `ID3 tag padding holds ${nz} non-zero bytes of ${end - o} (${j.what})`, base + o, end - o)];
}

// ---------------------------------------------------------------------------
// FLAC SEEKTABLE: points ascending, inside the stream, placeholders only at the end
// ---------------------------------------------------------------------------
export function flacSeekCheck(b) {
  let o = 0;
  if (at(b, 0, 'ID3')) o = 10 + (((b[6] & 127) << 21) | ((b[7] & 127) << 14) | ((b[8] & 127) << 7) | (b[9] & 127));
  if (!at(b, o, 'fLaC')) return [];
  o += 4; let total = 0, out = [];
  const blocks = [];
  for (;;) {
    if (o + 4 > b.length) break;
    const h = b[o], t = h & 0x7f, len = (b[o + 1] << 16) | (b[o + 2] << 8) | b[o + 3];
    blocks.push([t, o + 4, len]);
    o += 4 + len; if (h & 0x80) break;
  }
  const audioLen = b.length - o;
  for (const [t, s, len] of blocks) {
    if (t === 0) { total = ((b[s + 13] & 15) * 4294967296) + u32be(b, s + 14); }
    if (t !== 3) continue;
    const n = Math.floor(len / 18); let prevS = -1, prevO = -1, ph = false, bad = 0;
    for (let k = 0; k < n; k++) {
      const p = s + k * 18;
      const hi = u32be(b, p), lo = u32be(b, p + 4);
      if (hi === 0xffffffff && lo === 0xffffffff) { ph = true; continue; }
      const smp = hi * 4294967296 + lo, off = u32be(b, p + 8) * 4294967296 + u32be(b, p + 12);
      if (ph || smp <= prevS || off < prevO || (total && smp >= total) || off >= audioLen) bad++;
      prevS = smp; prevO = off;
    }
    if (bad || len % 18) {
      const j = judge(b.subarray(s, s + len));
      out.push(F(j.kind, `FLAC SEEKTABLE: ${bad} of ${n} seek points out of order or outside the stream${len % 18 ? `, ${len % 18} trailing bytes` : ''} (${j.what})`, s, len));
    }
  }
  return out;
}

// ---------------------------------------------------------------------------
// ZIP-based packages (DOCX / XLSX / PPTX / ODT / EPUB / JAR / APK / ZIP)
// ---------------------------------------------------------------------------
const KNOWN_EXTRA = new Set([0x0001, 0x000a, 0x5455, 0x7875, 0x7855, 0x000d, 0x9901, 0x6375, 0x7075, 0xd935, 0xcafe, 0x0017, 0x0015, 0x0014, 0x4453, 0x5855, 0x756e, 0xa220, 0x2605]);
export function zipCheck(b) {
  if (!at(b, 0, 'PK\x03\x04') && !(at(b, 0, 'PK') && b.length > 22)) return [];
  let eocd = -1; for (let i = b.length - 22; i >= Math.max(0, b.length - 65557); i--) if (b[i] === 0x50 && b[i + 1] === 0x4b && b[i + 2] === 5 && b[i + 3] === 6) { eocd = i; break; }
  if (eocd < 0) return [];
  const out = [];
  const cdN = u16le(b, eocd + 10), cdSize = u32le(b, eocd + 12), cdOff = u32le(b, eocd + 16), cl = u16le(b, eocd + 20);
  if (cl) { const d = b.subarray(eocd + 22, eocd + 22 + cl), j = judge(d); out.push(F(j.kind, `archive comment of ${cl} bytes (${j.what})`, eocd + 22, cl)); }
  if (eocd + 22 + cl < b.length) { const d = b.subarray(eocd + 22 + cl), j = judge(d); out.push(F(j.kind, `${d.length} bytes after the end of the archive (${j.what})`, eocd + 22 + cl, d.length)); }
  const entries = [];
  let p = cdOff;
  for (let k = 0; k < cdN && p + 46 <= b.length && at(b, p, 'PK\x01\x02'); k++) {
    const nl = u16le(b, p + 28), xl = u16le(b, p + 30), kl = u16le(b, p + 32);
    const e = { name: utf8.decode(b.subarray(p + 46, p + 46 + nl)), method: u16le(b, p + 10), flags: u16le(b, p + 8), csize: u32le(b, p + 20), usize: u32le(b, p + 24), local: u32le(b, p + 42) };
    if (kl) { const d = b.subarray(p + 46 + nl + xl, p + 46 + nl + xl + kl), j = judge(d); out.push(F(j.kind, `entry comment on "${e.name}" (${kl} bytes; ${j.what})`, p + 46 + nl + xl, kl)); }
    entries.push(e); p += 46 + nl + xl + kl;
  }
  if (!entries.length) return out;
  entries.sort((x, y) => x.local - y.local);
  if (entries[0].local > 0) { const d = b.subarray(0, entries[0].local), j = judge(d); out.push(F(j.kind, `${entries[0].local} bytes before the first entry (${j.what})`, 0, entries[0].local)); }
  for (let k = 0; k < entries.length; k++) {
    const e = entries[k], o = e.local;
    if (!at(b, o, 'PK\x03\x04')) continue;
    const nl = u16le(b, o + 26), xl = u16le(b, o + 28);
    // extra fields: known ids only, small sizes
    let q = o + 30 + nl; const qe = q + xl;
    while (q + 4 <= qe) {
      const id = u16le(b, q), sz = u16le(b, q + 2);
      if (!KNOWN_EXTRA.has(id) || sz > 64) { const d = b.subarray(q + 4, Math.min(qe, q + 4 + sz)), j = judge(d); out.push(F(j.kind, `unusual extra field 0x${id.toString(16).padStart(4, '0')} (${sz} bytes) on "${e.name}" (${j.what})`, q, sz + 4)); break; }
      q += 4 + sz;
    }
    let endE = o + 30 + nl + xl + e.csize;
    if (e.flags & 8) { endE += at(b, endE, 'PK\x07\x08') ? 16 : 12; }
    const next = k + 1 < entries.length ? entries[k + 1].local : cdOff;
    if (next > endE + 0) { const d = b.subarray(endE, next); if (d.some((x) => x)) { const j = judge(d); out.push(F(j.kind, `${next - endE} bytes between entries after "${e.name}" (${j.what})`, endE, next - endE)); } }
  }
  // Package manifest: every part must be declared.
  const names = entries.map((e) => e.name).filter((n) => !n.endsWith('/'));
  const read = (name) => { const e = entries.find((x) => x.name === name); if (!e || !at(b, e.local, 'PK\x03\x04')) return null; const nl = u16le(b, e.local + 26), xl = u16le(b, e.local + 28); const d = b.subarray(e.local + 30 + nl + xl, e.local + 30 + nl + xl + e.csize); try { return utf8.decode(e.method === 8 ? pako.inflateRaw(d) : d); } catch (err) { return null; } };
  const undeclared = [];
  const ct = read('[Content_Types].xml');
  if (ct != null) {
    const defs = new Set([...ct.matchAll(/<Default[^>]*Extension="([^"]+)"/gi)].map((m) => m[1].toLowerCase()));
    const ovr = new Set([...ct.matchAll(/<Override[^>]*PartName="([^"]+)"/gi)].map((m) => decodeURIComponent(m[1]).replace(/^\//, '').toLowerCase()));
    for (const n of names) { if (n === '[Content_Types].xml') continue; const ext = (n.split('.').pop() || '').toLowerCase(); if (!ovr.has(n.toLowerCase()) && !defs.has(ext)) undeclared.push(n); }
    // parts with a declared type but referenced by no relationship (images, binaries)
    const rels = names.filter((n) => /_rels\/.*\.rels$/.test(n)).map((n) => [n, read(n) || '']);
    const targets = new Set();
    for (const [rn, x] of rels) { const dir = rn.replace(/_rels\/[^/]*$/, ''); for (const m of x.matchAll(/Target="([^"]+)"/g)) { if (/^https?:|^mailto:/.test(m[1])) continue; const t = m[1].startsWith('/') ? m[1].slice(1) : (dir + m[1]); const parts = []; for (const seg of t.split('/')) { if (seg === '..') parts.pop(); else if (seg !== '.' && seg) parts.push(seg); } targets.add(parts.join('/').toLowerCase()); } }
    for (const n of names) if (!/(^|\/)_rels\/|^\[Content_Types\]\.xml$|^docProps\/|customXml\/itemProps|customXml\/item\d+\.xml$/i.test(n) && !targets.has(n.toLowerCase()) && /\.(bin|dat|png|jpe?g|gif|emf|wmf|zip|xml)$/i.test(n) && !undeclared.includes(n) && rels.length) undeclared.push(`${n} (no relationship points to it)`);
  } else {
    const man = read('META-INF/manifest.xml');
    const opfName = (read('META-INF/container.xml') || '').match(/full-path="([^"]+)"/);
    const opf = opfName ? read(opfName[1]) : null;
    if (man != null) { const listed = new Set([...man.matchAll(/manifest:full-path="([^"]+)"/g)].map((m) => m[1])); for (const n of names) if (!listed.has(n) && !/^(mimetype|META-INF\/.*)$/.test(n)) undeclared.push(n); }
    else if (opf != null) { const dir = opfName[1].replace(/[^/]*$/, ''); const listed = new Set([...opf.matchAll(/href="([^"]+)"/g)].map((m) => dir + decodeURIComponent(m[1]))); for (const n of names) if (!listed.has(n) && n !== opfName[1] && !/^(mimetype|META-INF\/.*)$/.test(n)) undeclared.push(n); }
  }
  if (undeclared.length) out.push(F(E.FAILED, `${undeclared.length} part(s) not declared by the package: ${undeclared.slice(0, 4).join(', ')}`, null, null));
  return out;
}

// ---------------------------------------------------------------------------
// Colour data under alpha = 0: exporters write a matte (constant / smooth) colour there;
// random-looking RGB under fully transparent pixels is a hiding place.
// ---------------------------------------------------------------------------
export function alphaZeroCheck(img) {
  const { width: w, height: h, data } = img;
  const n = w * h; let cnt = 0;
  for (let i = 0; i < n; i++) if (data[i * 4 + 3] === 0) cnt++;
  if (cnt < 1024) return { applicable: false, why: cnt ? `${cnt} transparent pixels (too few to judge)` : 'no fully transparent pixels', transparent: cnt };
  const rgb = new Uint8Array(cnt * 3); let q = 0;
  for (let i = 0; i < n; i++) if (data[i * 4 + 3] === 0) { rgb[q++] = data[i * 4]; rgb[q++] = data[i * 4 + 1]; rgb[q++] = data[i * 4 + 2]; }
  const e = entropy(rgb);
  // neighbour smoothness: matte or the original picture continues smoothly; random data does not
  let diff = 0, m = 0;
  for (let i = 1; i < n && m < 200000; i++) if (data[i * 4 + 3] === 0 && data[(i - 1) * 4 + 3] === 0) { diff += Math.abs(data[i * 4 + 1] - data[(i - 1) * 4 + 1]); m++; }
  const meanDiff = m ? diff / m : 0;
  return { applicable: true, transparent: cnt, entropy: e, meanNeighbourDiff: meanDiff, suspicious: e > 7.5 && meanDiff > 40 };
}

/** Sum over private / unknown objects: many small high-entropy blobs add up. */
export function privateTotalCheck(b, objs, already) {
  const priv = objs.filter((o) => (o.kind === 'blob' || o.kind === 'padding') && o.end > o.start && !already.some((f) => f.offset === o.start));
  const tot = priv.reduce((a, o) => a + (o.end - o.start), 0);
  if (tot <= 6144 || priv.length < 2) return [];
  const all = new Uint8Array(tot); let q = 0; for (const o of priv) { all.set(b.subarray(o.start, o.end), q); q += o.end - o.start; }
  const e = entropy(all);
  if (e <= 7.5) return [];
  return [F(E.UNDECLARED, `${priv.length} private / unknown objects hold ${Math.round(tot / 1024)} KB of high-entropy data together (${e.toFixed(2)} bits/byte): ${[...new Set(priv.map((o) => o.role))].slice(0, 3).join(', ')}`, priv[0].start, priv[0].end - priv[0].start, { size: tot, entropy: e })];
}

export const RESIDUAL_LIMITS = 'not checked: plain text in legitimate text fields (comments, tags, XMP properties, ICC text tags, Photoshop names), PNG row-filter choices, unused palette entries, cue / loop point values, small single private objects under 4 KB';

// ---------------------------------------------------------------------------
// Ogg: every logical stream must start with a known codec header
// ---------------------------------------------------------------------------
const OGG_CODECS = [['\x01vorbis', 'Vorbis'], ['OpusHead', 'Opus'], ['\x7fFLAC', 'FLAC'], ['Speex   ', 'Speex'], ['\x80theora', 'Theora'], ['fishead\0', 'Skeleton'], ['OVP80\x01', 'VP8'], ['\x80kate', 'Kate'], ['PCM     ', 'PCM'], ['CELT    ', 'CELT'], ['BBCD\0', 'Dirac'], ['\x01video\0\0\0', 'OGM video'], ['\x01audio\0\0\0', 'OGM audio'], ['\x01text\0\0\0', 'OGM text'], ['fisbone\0', 'Skeleton']];
export function oggStreamsCheck(b) {
  if (!at(b, 0, 'OggS')) return [];
  const streams = new Map(); let o = 0;
  while (o + 27 <= b.length) {
    if (!at(b, o, 'OggS')) { const n = latin1.decode(b.subarray(o, Math.min(b.length, o + 65536))).indexOf('OggS'); if (n <= 0) break; o += n; continue; }
    const serial = u32le(b, o + 14), nseg = b[o + 26]; let len = 0; for (let i = 0; i < nseg; i++) len += b[o + 27 + i];
    const ds = o + 27 + nseg;
    if (!streams.has(serial)) streams.set(serial, { first: b.subarray(ds, Math.min(b.length, ds + len)), pages: [] });
    streams.get(serial).pages.push([ds, Math.min(b.length, ds + len)]);
    o = ds + len;
  }
  const out = [];
  for (const [serial, st] of streams) {
    const known = OGG_CODECS.find(([sig]) => at(st.first, 0, sig));
    if (known) continue;
    const tot = st.pages.reduce((a, [s, e]) => a + e - s, 0), data = new Uint8Array(tot); let q = 0; for (const [s, e] of st.pages) { data.set(b.subarray(s, e), q); q += e - s; }
    const j = judge(data);
    out.push(F(j.kind, `logical stream ${serial.toString(16)} has no known codec header (${st.pages.length} page(s), ${tot} bytes; ${j.what})`, st.pages[0][0], tot));
  }
  return out;
}

// ---------------------------------------------------------------------------
// EXIF / TIFF IFDs: duplicate tags; unknown private tags holding large high-entropy values
// ---------------------------------------------------------------------------
const KNOWN_PRIVATE = new Set([0x8769, 0x8825, 0xa005, 0x927c, 0x8298, 0x83bb, 0x8773, 0x9286, 0xc4a5, 0xea1c, 0xea1d, 0x9c9b, 0x9c9c, 0x9c9d, 0x9c9e, 0x9c9f, 0x8649, 0x935c, 0x02bc, 0x4746, 0x4749, 0x8827, 0x8830, 0x8831, 0x8832, 0xc7a1]);
const knownTag = (t) => t < 0x8000 || KNOWN_PRIVATE.has(t) || (t >= 0x8822 && t <= 0x8835) || (t >= 0x9000 && t <= 0x9fff) || (t >= 0xa000 && t <= 0xa4ff) || (t >= 0xc612 && t <= 0xcd49);
export function exifTagCheck(b, base, end) {
  if (base + 8 > end) return [];
  const le = b[base] === 0x49;
  if (!(le ? at(b, base, 'II*\0') : at(b, base, 'MM\0*'))) return [];
  const u16 = (o) => (le ? b[o] | (b[o + 1] << 8) : (b[o] << 8) | b[o + 1]);
  const u32 = (o) => (le ? (b[o] | (b[o + 1] << 8) | (b[o + 2] << 16) | (b[o + 3] << 24)) >>> 0 : ((b[o] << 24) | (b[o + 1] << 16) | (b[o + 2] << 8) | b[o + 3]) >>> 0);
  const SZ = [0, 1, 1, 2, 4, 8, 1, 1, 2, 4, 8, 4, 8, 4];
  const out = [], seen = new Set(), queue = [[u32(base + 4), 'IFD0']];
  while (queue.length && seen.size < 8) {
    const [off, name] = queue.shift(); const p = base + off;
    if (!off || seen.has(off) || p + 2 > end) continue; seen.add(off);
    const n = u16(p); if (n > 512 || p + 2 + n * 12 > end) continue;
    const tags = new Map();
    for (let i = 0; i < n; i++) {
      const e = p + 2 + i * 12, tag = u16(e), type = u16(e + 2), cnt = u32(e + 4), size = (SZ[type] || 1) * cnt;
      tags.set(tag, (tags.get(tag) || 0) + 1);
      if (tag === 0x8769 || tag === 0x8825 || tag === 0xa005) queue.push([u32(e + 8), tag === 0x8769 ? 'Exif IFD' : tag === 0x8825 ? 'GPS IFD' : 'Interop IFD']);
      if (!knownTag(tag) && size > 1024) {
        const vo = base + u32(e + 8); const d = b.subarray(vo, Math.min(end, vo + size));
        const ent = entropy(d);
        const j = judge(d);
        if (j.kind !== E.FAILED || ent > 7) out.push(F(j.kind, `private ${name} tag 0x${tag.toString(16)} holds ${size} bytes (${j.what})`, vo, d.length, { size: d.length, entropy: ent }));
      }
    }
    const dups = [...tags].filter(([, c]) => c > 1).map(([t]) => `0x${t.toString(16)}`);
    if (dups.length) out.push(F(E.FAILED, `${name} repeats tag(s) ${dups.join(', ')} (each tag may appear once per IFD)`, p, 2 + n * 12));
  }
  return out;
}
