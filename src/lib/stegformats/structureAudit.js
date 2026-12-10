/**
 * Structure audit (pure, worker friendly; async only for the thumbnail
 * comparison). "Accounted" means explained, not trusted: every object a
 * container declares (EXIF thumbnail, MPF image, ICC, XMP, comments, text
 * chunks, private chunks, cover art, tag frames, unknown chunks) gets a
 * plausibility check for its declared role.
 *
 *   objectsFor(bytes) -> [{ start, end, role, kind, expect? }]   (expect: 'image' | 'jpeg')
 *   structureAudit(bytes) -> { findings: [{ kind (evidence kind, see verdict.js), text, offset, length, size?, entropy? }], objects }
 */
import pako from 'pako';
import { carveScanBytes } from '../forensics/forensicsOps.js';
import { detectMagic, findFlags, validatePayload } from './sniff.js';
import { EVIDENCE as E } from './verdict.js';
import { riffInspectData } from '../steganography/stegFormats.js';
import { mediaStructure } from './containers.js';
import { accountedRanges } from './accounted.js';
import { riffCheck, id3PaddingCheck, flacSeekCheck, zipCheck, privateTotalCheck, oggStreamsCheck, exifTagCheck, judgeBytes, RESIDUAL_LIMITS } from './structureChecks.js';

const at = (b, o, s) => { for (let i = 0; i < s.length; i++) if (b[o + i] !== s.charCodeAt(i)) return false; return true; };
const u16be = (b, o) => (b[o] << 8) | b[o + 1];
const u32be = (b, o) => ((b[o] << 24) | (b[o + 1] << 16) | (b[o + 2] << 8) | b[o + 3]) >>> 0;
const latin1 = new TextDecoder('latin1');
const utf8 = new TextDecoder('utf-8');

export function entropy(b, s = 0, e = b.length) {
  const n = e - s; if (n <= 0) return 0;
  const f = new Float64Array(256); for (let i = s; i < e; i++) f[b[i]]++;
  let h = 0; for (const c of f) if (c) { const q = c / n; h -= q * Math.log2(q); } return h;
}

// Evidence helpers: a signature is a payload only when validatePayload accepts the bytes.
const carvedKind = (h, d) => (validatePayload(h.type, d.subarray(h.offset, h.length ? h.offset + h.length : d.length)).ok ? E.VALIDATED : E.FAILED);
const carvedText = (h, d) => (carvedKind(h, d) === E.VALIDATED ? h.type : `${h.type} signature (does not validate)`);
function magicOf(d) { const m = detectMagic(d); if (!m || m.weak) return null; const ok = validatePayload(m.name, d).ok; return { kind: ok ? E.VALIDATED : E.FAILED, name: ok ? m.name : `${m.name} signature (does not validate)` }; }

const IMAGE_MAGIC = (b, o) => (b[o] === 0xff && b[o + 1] === 0xd8) || (b[o] === 0x89 && at(b, o + 1, 'PNG')) || at(b, o, 'GIF8') || (at(b, o, 'RIFF') && at(b, o + 8, 'WEBP')) || at(b, o, 'BM');

function tiff(b, base) {
  const le = b[base] === 0x49;
  const u16 = (o) => (le ? b[base + o] | (b[base + o + 1] << 8) : (b[base + o] << 8) | b[base + o + 1]);
  const u32 = (o) => (le ? (b[base + o] | (b[base + o + 1] << 8) | (b[base + o + 2] << 16) | (b[base + o + 3] << 24)) >>> 0 : ((b[base + o] << 24) | (b[base + o + 1] << 16) | (b[base + o + 2] << 8) | b[base + o + 3]) >>> 0);
  return { u16, u32 };
}

// ---------------------------------------------------------------------------
// Objects per container
// ---------------------------------------------------------------------------
function jpegObjects(b) {
  const objs = [];
  let o = 2;
  while (o + 4 <= b.length) {
    if (b[o] !== 0xff) { o++; continue; }
    const m = b[o + 1];
    if (m === 0xd8 || m === 0x01 || (m >= 0xd0 && m <= 0xd7) || m === 0xff) { o += m === 0xff ? 1 : 2; continue; }
    if (m === 0xd9) break;
    const len = u16be(b, o + 2), end = Math.min(b.length, o + 2 + len), ds = o + 4;
    if (m === 0xda) { let p = end; while (p + 1 < b.length) { if (b[p] === 0xff && b[p + 1] !== 0 && !(b[p + 1] >= 0xd0 && b[p + 1] <= 0xd7)) break; p++; } objs.push({ start: o, end: p, role: 'scan data', kind: 'compressed' }); o = p; continue; }
    if (m === 0xfe) objs.push({ start: ds, end, role: 'JPEG comment', kind: 'text' });
    else if (m === 0xe1 && at(b, ds, 'Exif\0')) {
      objs.push({ start: ds, end, role: 'EXIF', kind: 'exif' });
      try {
        const base = ds + 6, t = tiff(b, base);
        const ifd0 = t.u32(4), n0 = t.u16(ifd0), ifd1 = t.u32(ifd0 + 2 + n0 * 12);
        if (ifd1 && base + ifd1 < end) {
          const n1 = t.u16(ifd1); let off = 0, ln = 0;
          for (let i = 0; i < n1; i++) { const e2 = ifd1 + 2 + i * 12; const tag = t.u16(e2); if (tag === 0x0201) off = t.u32(e2 + 8); if (tag === 0x0202) ln = t.u32(e2 + 8); }
          if (off && ln) objs.push({ start: base + off, end: Math.min(end, base + off + ln), role: 'EXIF thumbnail', kind: 'thumbnail', expect: 'jpeg' });
        }
      } catch (e) { /* malformed EXIF */ }
    } else if (m === 0xe1 && at(b, ds, 'http://ns.adobe.com/xap/1.0/')) objs.push({ start: ds, end, role: 'XMP', kind: 'xmp' });
    else if (m === 0xe1 && at(b, ds, 'http://ns.adobe.com/xmp/extension/')) objs.push({ start: ds, end, role: 'extended XMP', kind: 'xmp' });
    else if (m === 0xe2 && at(b, ds, 'ICC_PROFILE')) objs.push({ start: ds + 14, end, role: 'ICC profile', kind: 'icc', seq: b[ds + 12], count: b[ds + 13] });
    else if (m === 0xe2 && at(b, ds, 'MPF\0')) {
      objs.push({ start: ds, end, role: 'MPF index', kind: 'meta' });
      try {
        const base = ds + 4, t = tiff(b, base), ifd = t.u32(4), n = t.u16(ifd);
        for (let i = 0; i < n; i++) { const e2 = ifd + 2 + i * 12; if (t.u16(e2) === 0xb002) { const cnt = t.u32(e2 + 4) / 16, off = t.u32(e2 + 8); for (let k = 0; k < cnt; k++) { const ent = off + k * 16, sz = t.u32(ent + 4), rel = t.u32(ent + 8); if (rel > 0 && sz > 0) objs.push({ start: base + rel, end: Math.min(b.length, base + rel + sz), role: `MPF image ${k + 1}`, kind: 'mpf', expect: 'jpeg' }); } } }
      } catch (e) { /* malformed MPF */ }
    } else if (m === 0xed) objs.push({ start: ds, end, role: 'Photoshop resources (APP13)', kind: 'blob' });
    else if (m === 0xe0) objs.push({ start: ds, end, role: 'JFIF / APP0', kind: 'meta' });
    else if (m >= 0xe0 && m <= 0xef) objs.push({ start: ds, end, role: `APP${m - 0xe0} segment`, kind: 'blob' });
    o = end;
  }
  try {
    const acc = accountedRanges(b);
    for (const r of acc.ranges) if (/Motion Photo/.test(r.role)) objs.push({ start: r.start, end: r.end, role: r.role.replace(/ \(declared in XMP\)/, ''), kind: 'motion', logicalEnd: acc.logicalEnd });
  } catch (e) { /* no trailer */ }
  return objs;
}

/** Motion Photo trailer: the declared video must start with an MP4 header, its boxes must tile
 *  the trailer, and only a vendor trailer (SEFH..SEFT) may follow. Returns a finding or null. */
function motionCheck(b, o) {
  const find = (kind, text, s2, e2, extra = {}) => ({ kind, text, offset: s2, length: e2 - s2, ...extra });
  const ftyp = (() => { for (let p = Math.max(0, Math.min(o.start, o.logicalEnd || o.start) - 4); p < o.end - 8; p++) if (at(b, p + 4, 'ftyp')) return p; return -1; })();
  if (ftyp < 0) return find(E.FAILED, `${o.role} has no MP4 header`, o.start, o.end);
  let p = ftyp, last = ftyp;
  const free = [];
  while (p + 8 <= b.length) {
    let n = u32be(b, p); const t = latin1.decode(b.subarray(p + 4, p + 8));
    if (n === 1 && p + 16 <= b.length) n = u32be(b, p + 8) * 4294967296 + u32be(b, p + 12);
    if (!/^[a-z0-9 ©]{4}$/i.test(t) || n < 8 || p + n > b.length) break;
    if (/^(free|skip|wide|uuid)$/.test(t) && n > 1024) free.push([p, p + n, t]);
    p += n; last = p;
  }
  let tail = [last, b.length];
  const sefh = latin1.decode(b.subarray(last, b.length)).indexOf('SEFH');
  if (sefh >= 0 && at(b, b.length - 4, 'SEFT')) tail = [last, last + sefh];
  for (const [s2, e2, t] of free) {
    const h = carveScanBytes(b.subarray(s2 + 8, e2));
    if (h.length) { const fb = b.subarray(s2 + 8, e2); return find(carvedKind(h[0], fb), `${carvedText(h[0], fb)} inside an MP4 "${t}" box of the ${o.role} (offset ${s2 + 8 + h[0].offset})`, s2, e2); }
    if (e2 - s2 > 4096 && entropy(b, s2 + 8, e2) > 7.5) return find(E.UNDECLARED, `large high-entropy MP4 "${t}" box in the ${o.role} (${Math.round((e2 - s2) / 1024)} KB)`, s2, e2, { size: e2 - s2 - 8, entropy: entropy(b, s2 + 8, e2) });
  }
  if (tail[1] - tail[0] > 0) {
    const h = carveScanBytes(b.subarray(tail[0], tail[1]));
    const tb = b.subarray(tail[0], tail[1]);
    return find(h.length ? carvedKind(h[0], tb) : E.FAILED, h.length ? `${carvedText(h[0], tb)} after the MP4 boxes of the ${o.role} (offset ${tail[0] + h[0].offset})` : `${tail[1] - tail[0]} bytes after the MP4 boxes of the ${o.role}`, tail[0], tail[1]);
  }
  if (!at(b, o.start + 4, 'ftyp') && Math.abs(o.start - ftyp) > 0) return find(E.FAILED, `${o.role} length declared in XMP does not match the video (declared start ${o.start}, MP4 starts at ${ftyp})`, ftyp, o.end);
  return null;
}

function pngObjects(b) {
  const objs = []; let o = 8;
  while (o + 12 <= b.length) {
    const len = u32be(b, o), type = latin1.decode(b.subarray(o + 4, o + 8)), ds = o + 8, de = Math.min(b.length, ds + len);
    if (type === 'IDAT') objs.push({ start: ds, end: de, role: 'image data (IDAT)', kind: 'compressed' });
    else if (['tEXt', 'zTXt', 'iTXt'].includes(type)) objs.push({ start: ds, end: de, role: `${type} chunk`, kind: 'pngtext', type });
    else if (type === 'eXIf') objs.push({ start: ds, end: de, role: 'eXIf chunk', kind: 'exifchunk' });
    else if (type === 'iCCP') objs.push({ start: ds, end: de, role: 'iCCP chunk', kind: 'compressed' });
    else if (!['IHDR', 'PLTE', 'IEND', 'tRNS', 'gAMA', 'cHRM', 'sRGB', 'pHYs', 'bKGD', 'hIST', 'sBIT', 'sPLT', 'tIME', 'acTL', 'fcTL', 'fdAT', 'cICP', 'mDCv', 'cLLi'].includes(type)) objs.push({ start: ds, end: de, role: `${type} chunk (${type[0] === type[0].toLowerCase() ? 'ancillary' : 'critical'}, not standard)`, kind: 'blob' });
    if (type === 'IEND') break;
    o = de + 4;
  }
  return objs;
}

function riffObjects(b) {
  const objs = [];
  try {
    const r = riffInspectData(b);
    for (const it of r.items) {
      const ds = it.offset + 8, de = Math.min(b.length, ds + it.length);
      const id = it.type.trim();
      if (id === 'data') objs.push({ start: ds, end: de, role: 'sample data', kind: 'compressed' });
      else if (id === 'LIST') objs.push({ start: ds, end: de, role: 'LIST chunk', kind: 'riffinfo' });
      else if (id === 'id3' || id === 'ID3') { const sub = mediaObjects(b.subarray(ds, de), ds); if (sub.length) objs.push(...sub); else objs.push({ start: ds, end: de, role: 'ID3 tag chunk', kind: 'meta' }); }
      else if (/^(JUNK|junk|PAD|FLLR|filr)$/.test(id)) objs.push({ start: ds, end: de, role: `${id} chunk (filler)`, kind: 'padding' });
      else if (!['fmt', 'fact', 'cue', 'bext', 'smpl', 'inst', 'JUNK', 'PAD', 'junk', 'iXML', 'axml', 'VP8', 'VP8L', 'VP8X', 'ALPH', 'ANIM', 'ANMF', 'EXIF', 'XMP', 'ICCP'].includes(id)) objs.push({ start: ds, end: de, role: `${id} chunk (not standard)`, kind: 'blob' });
    }
  } catch (e) { /* not RIFF */ }
  return objs;
}

const UDTA_KNOWN = /^(meta|hdlr|ilst|chpl|Xtra|name|cprt|AllF|SDLN|smrd|smta|auth|titl|dscp|perf|gnre|rtng|clsf|kywd|loci|yrrc|albm|tags|\u00a9...|ID32|tnam|keys|udta|uuid|free|skip|CNTH|CNCV|CNMN|CNFV|PANA|LOOP|SelO|WLOC|NCDT|MVTG|manu|modl|FIRM|LENS|CAME|SETT|mdcd)$/;
const AIFF_STD = ['COMM', 'FVER', 'SSND', 'MARK', 'INST', 'MIDI', 'AESD', 'FLLR', 'CHAN', 'basc', 'cate', 'trns', 'PAD ', 'COMT', 'NAME', 'AUTH', '(c) ', 'ANNO', 'APPL', 'ID3 ', 'id3 '];
function mediaObjects(b, base = 0) {
  const objs = [];
  let r = null; try { r = mediaStructure(b); } catch (e) { r = null; }
  if (!r || !r.items) return objs;
  const push = (o) => objs.push({ ...o, start: o.start + base, end: o.end + base });
  // parent box of an item from its indentation (MP4 / Matroska trees)
  const stack = [];
  const parentOf = (it) => it.parent;
  for (const it of r.items) { const depth = (String(it.type).match(/^ */)[0].length) >> 1; stack.length = depth; it.parent = depth ? stack[depth - 1] : null; stack[depth] = String(it.type).trim(); }
  for (const it of r.items) {
    const t = String(it.type || '').trim();
    const pl = it.payload;
    if (pl && /^(APIC|PIC)$/.test(t)) push({ start: pl.offset, end: pl.offset + pl.length, role: 'ID3 attached picture', kind: 'cover', expect: 'image' });
    else if (pl && t === 'GEOB') push({ start: pl.offset, end: pl.offset + pl.length, role: 'ID3 GEOB object', kind: 'object', mime: /:\s*([^,]*),/.exec(it.note || '')?.[1] });
    else if (pl && /^(PRIV|UFID)$/.test(t)) push({ start: pl.offset, end: pl.offset + pl.length, role: `ID3 ${t} frame`, kind: 'blob' });
    else if (/^(COMM|TXXX|USLT|T[A-Z0-9]{3}|W[A-Z0-9]{3})$/.test(t)) push({ start: it.offset + 10, end: it.offset + it.length, role: `ID3 ${t} frame`, kind: 'text' });
    else if (/^(free|skip|wide)$/.test(t)) push({ start: it.offset + 8, end: it.offset + it.length, role: `${t} box (filler)`, kind: 'padding' });
    else if (t === 'Void') push({ start: it.offset + Math.min(9, it.length), end: it.offset + it.length, role: 'Void element (filler)', kind: 'padding' });
    else if (t === 'uuid') push({ start: it.offset, end: it.offset + it.length, role: 'uuid box', kind: 'blob' });
    else if (parentOf(it) === 'udta' && !UDTA_KNOWN.test(t)) push({ start: it.offset + 8, end: it.offset + it.length, role: `unknown "${t}" box in moov/udta`, kind: 'blob' });
    else if (r.format === 'AIFF' && t === 'FLLR') push({ start: it.offset + 8, end: it.offset + it.length, role: 'FLLR chunk (filler)', kind: 'padding' });
    else if (/^(ID3 |id3 )$/.test(String(it.type).replace(/^\s+/, '')) && r.format === 'AIFF') { const s0 = it.offset + 8; for (const x of mediaObjects(b.subarray(s0, it.offset + it.length), s0)) objs.push({ ...x, start: x.start + base, end: x.end + base }); }
    else if (r.format === 'AIFF' && it.offset > 0 && !AIFF_STD.includes(String(it.type).replace(/^\s\s/, ''))) push({ start: it.offset + 8, end: it.offset + it.length, role: `${t} chunk (not standard)`, kind: 'blob' });
    else if (r.format === 'AIFF' && /^(COMT|NAME|AUTH|\(c\)|ANNO)$/.test(t)) push({ start: it.offset + 8, end: it.offset + it.length, role: `${t} chunk`, kind: 'text' });
    else if (/^(SSND|MPEG frames|mdat|Cluster|OggS page)$/.test(t)) push({ start: it.offset, end: it.offset + it.length, role: t, kind: 'compressed' });
  }
  for (const g of r.regions || []) {
    if (g.label === 'Non-zero FLAC padding') push({ start: g.offset, end: g.offset + g.length, role: 'FLAC PADDING block', kind: 'padding' });
    else if (/^PICTURE /.test(g.label)) push({ start: g.offset, end: g.offset + g.length, role: 'FLAC PICTURE block', kind: 'cover', expect: 'image' });
    else if (g.label === 'Cover art') push({ start: g.offset, end: g.offset + g.length, role: 'MP4 cover art', kind: 'cover', expect: 'image' });
    else if (/^APPLICATION (riff|aiff|w64 |rf64)/.test(g.label)) push({ start: g.offset, end: g.offset + g.length, role: `FLAC ${g.label} block (foreign metadata)`, kind: 'foreign', id: g.label.slice(12, 16) });
    else if (/^APPLICATION /.test(g.label)) push({ start: g.offset, end: g.offset + g.length, role: `FLAC ${g.label} block`, kind: 'blob' });
    else if (/^Attachment /.test(g.label)) { const at2 = (r.attachments || []).find((x) => x.offset === g.offset); push({ start: g.offset, end: g.offset + g.length, role: `Matroska attachment ${g.label.slice(11)}`, kind: 'object', mime: at2 && at2.mime }); }
  }
  // Tag texts of every container (ID3, Vorbis/Opus comments, MP4 ilst, Matroska tags, AIFF text chunks).
  for (const tx of r.texts || []) objs.push({ start: (tx.offset || 0) + base, end: (tx.offset || 0) + base, role: `${tx.kind} "${String(tx.key || '').slice(0, 40)}"`, kind: 'tagtext', value: String(tx.value || '') });
  return objs;
}

/** FLAC picture structure (also the payload of Ogg METADATA_BLOCK_PICTURE): image bytes or null. */
function flacPictureData(d) {
  try { const ml = u32be(d, 4); const dl = u32be(d, 8 + ml); const pos = 12 + ml + dl + 16; const n = u32be(d, pos); if (pos + 4 + n > d.length + 4) return null; return d.subarray(pos + 4, pos + 4 + n); } catch (e) { return null; }
}


/** Ogg: the comment packet (2nd packet of the first stream) reassembled across pages; METADATA_BLOCK_PICTURE values. */
function oggPictures(b) {
  if (!at(b, 0, 'OggS')) return [];
  let o = 0, serial = null, cur = [], packets = 0, packet = null;
  while (o + 27 <= b.length && at(b, o, 'OggS') && packet == null) {
    const ser = b[o + 14] | (b[o + 15] << 8) | (b[o + 16] << 16) | (b[o + 17] << 24);
    const n = b[o + 26]; let p = o + 27 + n;
    if (serial == null) serial = ser;
    for (let i = 0; i < n; i++) {
      const L = b[o + 27 + i];
      if (ser === serial) { cur.push(b.subarray(p, p + L)); if (L < 255) { if (packets === 1) { packet = cur; break; } packets++; cur = []; } }
      p += L;
    }
    o = p;
  }
  if (!packet) return [];
  const tot = packet.reduce((a, x) => a + x.length, 0), d = new Uint8Array(tot); let q = 0; for (const x of packet) { d.set(x, q); q += x.length; }
  let p = at(d, 0, '\x03vorbis') ? 7 : at(d, 0, 'OpusTags') ? 8 : -1;
  if (p < 0) return [];
  const u32le = (i) => (d[i] | (d[i + 1] << 8) | (d[i + 2] << 16) | (d[i + 3] << 24)) >>> 0;
  p += 4 + u32le(p); const cnt = u32le(p); p += 4; const out = [];
  for (let k = 0; k < cnt && p + 4 <= d.length; k++) { const L = u32le(p); const c = latin1.decode(d.subarray(p + 4, p + 4 + L)); p += 4 + L; if (/^METADATA_BLOCK_PICTURE=/i.test(c)) out.push(c.slice(c.indexOf('=') + 1)); }
  return out;
}


// XMP properties that carry base64 media by specification (depth maps, Google camera images, XMP thumbnails),
// with the property that declares their type.
const XMP_MEDIA = [['GDepth:Data', 'GDepth:Mime'], ['GDepth:Confidence', 'GDepth:ConfidenceMime'], ['GImage:Data', 'GImage:Mime'], ['xmpGImg:image', 'xmpGImg:format'], ['xapGImg:image', 'xapGImg:format']];
const xmpProp = (t, name) => { const re = new RegExp(`${name}\\s*=\\s*"([^"]*)"|<${name}>([\\s\\S]*?)</${name}>`, 'g'); const out = []; let m; while ((m = re.exec(t))) out.push({ value: m[1] != null ? m[1] : m[2], index: m.index, len: m[0].length }); return out; };
/** Standard + extended XMP joined (extended parts ordered by their offset field). */
function xmpText(b, objs) {
  let main = '', ext = [];
  for (const o of objs.filter((x) => x.kind === 'xmp')) {
    const d = b.subarray(o.start, o.end);
    if (at(d, 0, 'http://ns.adobe.com/xmp/extension/')) { const off = u32be(d, 35 + 32 + 4); ext.push([off, d.subarray(35 + 32 + 8)]); }
    else { const z = d.indexOf(0); main += latin1.decode(d.subarray(z + 1)); }
  }
  ext.sort((x, y) => x[0] - y[0]);
  return main + ext.map((x) => latin1.decode(x[1])).join('');
}
function xmpCheck(b, objs) {
  if (!objs.some((x) => x.kind === 'xmp')) return [];
  let t = xmpText(b, objs); const out = [];
  for (const [prop, mimeProp] of XMP_MEDIA) {
    const vals = xmpProp(t, prop); if (!vals.length) continue;
    const mime = (xmpProp(t, mimeProp)[0] || {}).value || '';
    for (const v of vals) {
      let bin = null; try { const s2 = v.value.replace(/\s+/g, ''); bin = Uint8Array.from(atob(s2.length % 4 ? s2 + '='.repeat(4 - (s2.length % 4)) : s2).slice(0, 64), (c) => c.charCodeAt(0)); } catch (e) { bin = null; }
      const m = bin && detectMagic(bin);
      const want = /png/i.test(mime) ? 'PNG' : /jpe?g/i.test(mime) ? 'JPEG' : /webp/i.test(mime) ? 'WEBP' : /gif/i.test(mime) ? 'GIF' : null;
      if (!bin || !m || m.weak || (want && !new RegExp(want, 'i').test(m.name)) || !/PNG|JPEG|WEBP|GIF|TIFF/i.test(m.name)) out.push({ kind: E.FAILED, text: `XMP ${prop}${mime ? ` (declared ${mime})` : ''} is ${m && !m.weak ? m.name : 'not decodable media'}` });
    }
    // documented media: blank it so the generic sniff below does not report it
    t = t.replace(new RegExp(`(${prop}\\s*=\\s*")[^"]*"|(<${prop}>)[\\s\\S]*?(</${prop}>)`, 'g'), (all, a1, b1, c1) => (a1 ? `${a1}"` : `${b1}${c1}`));
  }
  const sn = sniffText(new TextEncoder().encode(t)); const fl = findFlags(t, 1);
  if (fl.length) out.push({ kind: E.FLAG, text: `flag-format text in the XMP: ${fl[0]}` });
  else if (sn.length) out.push({ kind: sn[0].kind, text: `${sn[0].name} inside the XMP` });
  const x = objs.find((o) => o.kind === 'xmp');
  return out.map((f) => ({ ...f, offset: x.start, length: x.end - x.start }));
}

/** JPEG quantisation / Huffman tables defined but never referenced by a frame or scan (a note, not a finding). */
function jpegUnusedTables(b) {
  if (!(b[0] === 0xff && b[1] === 0xd8)) return [];
  const dq = new Map(), dh = new Map(), uq = new Set(), uh = new Set(); let o = 2;
  while (o + 4 <= b.length) {
    if (b[o] !== 0xff) { o++; continue; }
    const m = b[o + 1]; if (m === 0xd9) break;
    if (m === 0xd8 || m === 0x01 || (m >= 0xd0 && m <= 0xd7) || m === 0xff) { o += m === 0xff ? 1 : 2; continue; }
    const len = u16be(b, o + 2), e = Math.min(b.length, o + 2 + len);
    if (m === 0xdb) { let p = o + 4; while (p < e) { const pq = b[p] >> 4, id = b[p] & 15; dq.set(id, o); p += 1 + (pq ? 128 : 64); } }
    else if (m === 0xc4) { let p = o + 4; while (p + 17 <= e) { const cls = b[p] >> 4, id = b[p] & 15; let n = 0; for (let i = 1; i <= 16; i++) n += b[p + i]; dh.set(`${cls ? 'AC' : 'DC'}${id}`, o); p += 17 + n; } }
    else if (m >= 0xc0 && m <= 0xcf && m !== 0xc4 && m !== 0xc8 && m !== 0xcc) { const nc = b[o + 9]; for (let i = 0; i < nc; i++) uq.add(b[o + 10 + i * 3 + 2]); }
    else if (m === 0xda) { const nc = b[o + 4]; for (let i = 0; i < nc; i++) { const t = b[o + 5 + i * 2 + 1]; uh.add(`DC${t >> 4}`); uh.add(`AC${t & 15}`); } let p = e; while (p + 1 < b.length && !(b[p] === 0xff && b[p + 1] !== 0 && !(b[p + 1] >= 0xd0 && b[p + 1] <= 0xd7))) p++; o = p; continue; }
    o = e;
  }
  const uq2 = !uq.size ? [] : [...dq.keys()].filter((k) => !uq.has(k)).map((k) => `quantisation table ${k}`);
  const uh2 = uh.size ? [...dh.keys()].filter((k) => !uh.has(k)).map((k) => `Huffman table ${k}`) : [];
  const un = [...uq2, ...uh2];
  return un.length ? [{ kind: E.NOTE, text: `defined but never used: ${un.join(', ')}`, offset: null, length: null }] : [];
}

const FONT_MAGIC = (d) => (d[0] === 0 && d[1] === 1 && d[2] === 0 && d[3] === 0) || at(d, 0, 'OTTO') || at(d, 0, 'wOFF') || at(d, 0, 'wOF2') || at(d, 0, 'true') || at(d, 0, 'ttcf');

export function objectsFor(bytes) {
  const b = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  if (b[0] === 0xff && b[1] === 0xd8) return jpegObjects(b);
  if (b[0] === 0x89 && at(b, 1, 'PNG')) return pngObjects(b);
  if (at(b, 0, 'RIFF')) return riffObjects(b);
  return mediaObjects(b);
}

// ---------------------------------------------------------------------------
// Audit
// ---------------------------------------------------------------------------
function textContent(b, o) {
  const d = b.subarray(o.start, o.end);
  if (o.kind === 'pngtext') {
    const z = d.indexOf(0); if (z < 0) return d;
    if (o.type === 'tEXt') return d.subarray(z + 1);
    if (o.type === 'zTXt') { try { return pako.inflate(d.subarray(z + 2)); } catch (e) { return d.subarray(z + 2); } }
    // iTXt: keyword\0 flag method lang\0 translated\0 text
    const flag = d[z + 1]; let p = z + 3; for (let k = 0; k < 2; k++) { const q = d.indexOf(0, p); p = q < 0 ? d.length : q + 1; }
    if (flag) { try { return pako.inflate(d.subarray(p)); } catch (e) { return d.subarray(p); } }
    return d.subarray(p);
  }
  return d;
}

/** File signatures inside a text: raw, and inside base64 runs. [{ name, kind }] (kind validated-payload only when the bytes validate). */
function sniffText(u8) {
  const out = [];
  const m0 = magicOf(u8); if (m0) out.push(m0);
  const s = latin1.decode(u8.subarray(0, Math.min(u8.length, 4 * 1048576)));
  for (const tok of (s.match(/[A-Za-z0-9+/]{64,}={0,2}/g) || []).slice(0, 20)) {
    try { const bin = atob(tok.length % 4 ? tok + '='.repeat(4 - (tok.length % 4)) : tok); const d = Uint8Array.from(bin, (c) => c.charCodeAt(0)); const m = magicOf(d); if (m) out.push({ kind: m.kind, name: `${m.name} (base64, ${Math.round(bin.length / 1024)} KB)` }); } catch (e) { /* not base64 */ }
  }
  out.sort((a, c) => (a.kind === E.VALIDATED ? 0 : 1) - (c.kind === E.VALIDATED ? 0 : 1));
  return out;
}

function iccCheck(b, objs) {
  const parts = objs.filter((o) => o.kind === 'icc').sort((x, y) => (x.seq || 0) - (y.seq || 0));
  if (!parts.length) return null;
  const tot = parts.reduce((n, o) => n + (o.end - o.start), 0);
  const icc = new Uint8Array(tot); let p = 0; for (const o of parts) { icc.set(b.subarray(o.start, o.end), p); p += o.end - o.start; }
  if (icc.length < 132 || !at(icc, 36, 'acsp')) return { text: 'ICC profile does not parse (no "acsp" signature)', start: parts[0].start, len: tot };
  const declared = u32be(icc, 0), n = u32be(icc, 128);
  if (n > 1000 || 132 + n * 12 > icc.length) return { text: 'ICC profile tag table is malformed', start: parts[0].start, len: tot };
  let maxEnd = 132 + n * 12;
  for (let i = 0; i < n; i++) { const off = u32be(icc, 132 + i * 12 + 4), sz = u32be(icc, 132 + i * 12 + 8); if (off + sz > declared) return { text: 'ICC profile tag points outside the profile', start: parts[0].start, len: tot }; maxEnd = Math.max(maxEnd, off + sz); }
  const slack = Math.min(declared, icc.length) - maxEnd;
  if (slack > 1024) return { text: `ICC profile has ${slack} bytes not covered by any tag`, start: parts[0].start, len: tot };
  return null;
}

async function looksAlike(thumb, main) {
  if (typeof createImageBitmap === 'undefined' || typeof OffscreenCanvas === 'undefined') return null;
  const grid = async (bytes) => {
    const bm = await createImageBitmap(new Blob([bytes], { type: 'image/jpeg' }));
    const c = new OffscreenCanvas(16, 16); const x = c.getContext('2d', { willReadFrequently: true });
    x.drawImage(bm, 0, 0, 16, 16); if (bm.close) bm.close();
    const d = x.getImageData(0, 0, 16, 16).data; const g = new Float64Array(256);
    for (let i = 0; i < 256; i++) g[i] = 0.299 * d[i * 4] + 0.587 * d[i * 4 + 1] + 0.114 * d[i * 4 + 2];
    return g;
  };
  try {
    const [a, c] = await Promise.all([grid(thumb), grid(main)]);
    const mean = (v) => v.reduce((s, x) => s + x, 0) / v.length;
    const ma = mean(a), mc = mean(c); let num = 0, da = 0, dc = 0;
    for (let i = 0; i < 256; i++) { num += (a[i] - ma) * (c[i] - mc); da += (a[i] - ma) ** 2; dc += (c[i] - mc) ** 2; }
    return da && dc ? num / Math.sqrt(da * dc) : null;
  } catch (e) { return null; }
}

export async function structureAudit(bytes) {
  const b = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  const objs = objectsFor(b);
  const findings = [];
  const add = (kind, text, o, extra = {}) => findings.push({ kind, text, offset: o ? o.start : null, length: o ? o.end - o.start : null, ...extra });
  for (const o of objs) {
    if (o.kind === 'tagtext') {
      if (/^METADATA_BLOCK_PICTURE/i.test(o.role.split('"')[1] || '')) continue; // checked from the whole comment packet below
      const sn = sniffText(new TextEncoder().encode(o.value));
      const fl = findFlags(o.value, 1);
      if (fl.length) add(E.FLAG, `flag-format text in the ${o.role}: ${fl[0]}`, o);
      else if (sn.length) add(sn[0].kind, `${sn[0].name} inside the ${o.role}`, o);
      continue;
    }
    if (o.end <= o.start || o.kind === 'compressed') continue;
    if (o.kind === 'motion') { const f = motionCheck(b, o); if (f) findings.push(f); continue; }
    if (o.kind === 'padding') {
      // filler must be filler: zeros (or one repeated byte); anything else is judged for what it holds
      const fd = b.subarray(o.start, o.end); let nz = 0, first = fd[0];
      for (let i = 0; i < fd.length; i++) if (fd[i] !== 0 && fd[i] !== first) nz++;
      if (nz) { const j = judgeBytes(fd); add(j.kind, `${o.role} is not filler: ${nz} bytes of other content (${j.what})`, o); }
      continue;
    }
    if (o.kind === 'foreign') {
      // flac --keep-foreign-metadata: each block holds one chunk of the original RIFF / AIFF / W64 file (or its header).
      const fd = b.subarray(o.start, o.end), w64 = o.id === 'w64 ';
      const hdr = w64 ? fd.length >= 24 : fd.length >= 8 && /^[\x20-\x7e]{4}$/.test(latin1.decode(fd.subarray(0, 4)));
      const sz = hdr && !w64 ? (o.id === 'aiff' ? u32be(fd, 4) : (fd[4] | (fd[5] << 8) | (fd[6] << 16) | (fd[7] << 24)) >>> 0) : 0;
      const id4 = latin1.decode(fd.subarray(0, 4));
      const fits = w64 || /^(RIFF|RF64|FORM)$/.test(id4) || /^(data|SSND)$/.test(id4) || 8 + sz <= fd.length + 1;
      if (!hdr || !fits) add(E.FAILED, `${o.role} does not hold a ${o.id.trim().toUpperCase()} chunk`, o);
      continue;
    }
    const d = b.subarray(o.start, o.end);
    // Declared images must be images.
    if (o.expect) {
      const okMagic = o.expect === 'jpeg' ? d[0] === 0xff && d[1] === 0xd8 : IMAGE_MAGIC(d, 0);
      if (!okMagic) { const mm = magicOf(d); add(mm ? mm.kind : E.FAILED, `${o.role} is not ${o.expect === 'jpeg' ? 'a JPEG' : 'an image'}${mm ? `: ${mm.name}` : ` (entropy ${entropy(d).toFixed(2)} bits/byte)`}`, o); continue; }
    }
    // Carve inside: signatures that do not belong to the declared role.
    const inner = objs.filter((x) => x !== o && x.start >= o.start && x.end <= o.end && x.expect);
    const hits = carveScanBytes(d.length > 32 * 1048576 ? d.subarray(0, 32 * 1048576) : d)
      .filter((h) => !(o.expect && h.offset === 0))
      .filter((h) => !inner.some((x) => o.start + h.offset >= x.start && o.start + h.offset < x.end))
      .filter((h) => !(o.kind === 'pngtext' && /ZLIB|DEFLATE/i.test(h.type)));
    const foreign = hits.filter((h) => !(o.expect && /JPEG|PNG|GIF|WEBP|BMP|TIFF|EXIF/i.test(h.type) && h.offset < 16) && !(o.kind === 'exif' && /JPEG|TIFF/i.test(h.type)) && !(o.kind === 'mpf' && /JPEG|TIFF/i.test(h.type)) && !(o.kind === 'cover' && /JPEG|PNG|GIF|TIFF|EXIF/i.test(h.type)) && !(o.kind === 'object'));
    if (foreign.length) { add(carvedKind(foreign[0], d), `${carvedText(foreign[0], d)} inside the ${o.role} (offset ${o.start + foreign[0].offset}, ${foreign[0].length || '?'} B)`, o); continue; }
    if (o.kind === 'object') {
      const mime = String(o.mime || '').toLowerCase(); const m = detectMagic(d);
      const fits = /font|truetype|opentype|sfnt/.test(mime) ? FONT_MAGIC(d) : /^image\//.test(mime) ? IMAGE_MAGIC(d, 0) : null;
      if (fits === false) { const mm = magicOf(d); add(mm ? mm.kind : E.FAILED, `${o.role} is declared ${mime} but is ${mm ? mm.name : 'not that type'}`, o); continue; }
      if (fits === null && m && !m.weak && /zip|rar|7z|executable|elf|gzip/i.test(m.name)) { add(E.FAILED, `${o.role} carries ${m.name}${mime ? ` (declared ${mime})` : ''}`, o); continue; }
      continue;
    }
    // Text-bearing objects: their content is sniffed for files (raw and base64).
    if (['text', 'pngtext', 'riffinfo'].includes(o.kind)) {
      const sn = sniffText(textContent(b, o));
      if (sn.length) { add(sn[0].kind, `${sn[0].name} inside the ${o.role}`, o); continue; }
    }
    if (o.kind === 'exifchunk' && !(at(d, 0, 'II*\0') || at(d, 0, 'MM\0*'))) { add(E.FAILED, `eXIf chunk is not EXIF (no TIFF header; entropy ${entropy(d).toFixed(2)})`, o); continue; }
    // Large high-entropy blobs in places that should hold small structured metadata.
    if ((['exif', 'exifchunk', 'meta', 'riffinfo', 'text'].includes(o.kind) && d.length > 4096) || (o.kind === 'blob' && d.length > 1024)) {
      const thumbs = objs.filter((x) => x.kind === 'thumbnail' && x.start >= o.start && x.end <= o.end);
      let e = entropy(d);
      if (thumbs.length) { // EXIF: judge the part outside the thumbnail
        const parts = []; let p = o.start; for (const t of thumbs) { parts.push(b.subarray(p, t.start)); p = t.end; } parts.push(b.subarray(p, o.end));
        const rest = new Uint8Array(parts.reduce((n, x) => n + x.length, 0)); let q = 0; for (const x of parts) { rest.set(x, q); q += x.length; }
        e = rest.length > 4096 ? entropy(rest) : 0;
      }
      const m = /exif/.test(o.kind) ? null : detectMagic(d);
      if (e > 7.5 && !(m && !m.weak)) add(E.UNDECLARED, `large high-entropy ${o.role} (${(d.length / 1024).toFixed(1)} KB, ${e.toFixed(2)} bits/byte)`, o, { size: d.length, entropy: e });
    }
  }
  for (const v of oggPictures(b)) {
    let pic = null; try { const bin = atob(v.replace(/\s+/g, '')); pic = Uint8Array.from(bin, (c) => c.charCodeAt(0)); } catch (e) { pic = null; }
    const o = { start: 0, end: 0 };
    if (!pic) { add(E.FAILED, 'Ogg METADATA_BLOCK_PICTURE is not valid base64', o); continue; }
    const img = flacPictureData(pic);
    const mime = (() => { try { const ml = u32be(pic, 4); return latin1.decode(pic.subarray(8, 8 + ml)); } catch (e) { return ''; } })();
    if (!img || !IMAGE_MAGIC(img, 0)) { const mm = img && magicOf(img); add(mm ? mm.kind : E.FAILED, `Ogg METADATA_BLOCK_PICTURE (declared ${mime || 'no type'}) is not an image${mm ? `: ${mm.name}` : ''}`, o); continue; }
    const foreign = carveScanBytes(img).filter((h) => h.offset > 16 && !/JPEG|PNG|GIF|TIFF|EXIF/i.test(h.type));
    if (foreign.length) add(carvedKind(foreign[0], img), `${carvedText(foreign[0], img)} inside the Ogg METADATA_BLOCK_PICTURE image`, o);
  }
  findings.push(...xmpCheck(b, objs));
  try {
    findings.push(...riffCheck(b));
    findings.push(...id3PaddingCheck(b));
    // ID3 tags stored as a WAV / AIFF chunk
    if (at(b, 0, 'RIFF') || at(b, 0, 'FORM')) {
      const le = at(b, 0, 'RIFF'); let o = 12; const end = Math.min(b.length, 8 + (le ? (b[4] | (b[5] << 8) | (b[6] << 16) | (b[7] << 24)) >>> 0 : u32be(b, 4)));
      while (o + 8 <= end) { const id = latin1.decode(b.subarray(o, o + 4)); const sz = le ? (b[o + 4] | (b[o + 5] << 8) | (b[o + 6] << 16) | (b[o + 7] << 24)) >>> 0 : u32be(b, o + 4); if (/^(id3 |ID3 )$/.test(id)) findings.push(...id3PaddingCheck(b.subarray(o + 8, o + 8 + sz), o + 8)); if (!/^[\x20-\x7e]{4}$/.test(id)) break; o += 8 + sz + (sz & 1); }
    }
    findings.push(...flacSeekCheck(b));
    findings.push(...oggStreamsCheck(b));
    findings.push(...jpegUnusedTables(b));
    for (const o of objs.filter((x) => x.expect && b[x.start] === 0xff && b[x.start + 1] === 0xd8)) for (const f of jpegUnusedTables(b.subarray(o.start, o.end))) findings.push({ ...f, text: `${o.role}: ${f.text}`, offset: o.start, length: o.end - o.start });
    for (const o of objs.filter((x) => x.kind === 'exif')) findings.push(...exifTagCheck(b, o.start + 6, o.end));
    for (const o of objs.filter((x) => x.kind === 'exifchunk')) findings.push(...exifTagCheck(b, o.start, o.end));
    findings.push(...zipCheck(b));
    findings.push(...privateTotalCheck(b, objs, findings));
  } catch (e) { /* malformed container: other analysers report it */ }
  const icc = iccCheck(b, objs);
  if (icc) findings.push({ kind: E.FAILED, text: icc.text, offset: icc.start, length: icc.len });
  // EXIF thumbnail must show the same picture.
  const th = objs.find((o) => o.kind === 'thumbnail');
  if (th && b[th.start] === 0xff && b[th.start + 1] === 0xd8 && !findings.some((f) => f.offset === th.start)) {
    const r = await looksAlike(b.slice(th.start, th.end), b);
    if (r != null && r < 0.5) findings.push({ kind: E.FAILED, text: `EXIF thumbnail shows a different picture (correlation ${r.toFixed(2)})`, offset: th.start, length: th.end - th.start });
  }
  return { findings, objects: objs.filter((o) => o.kind !== 'tagtext').map((o) => ({ offset: o.start, length: o.end - o.start, role: o.role })), limits: RESIDUAL_LIMITS };
}
