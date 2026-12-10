/**
 * Byte ranges a container format itself accounts for (pure). Carving and
 * trailing-data analysers report only objects outside these ranges; accounted
 * objects are listed as structure with their role.
 *
 * JPEG: every APP / COM segment (EXIF incl. its TIFF header and thumbnail, ICC,
 * XMP incl. extended XMP, JFIF thumbnail, Photoshop IRB, maker notes), MPF
 * secondary images declared in the APP2 MPF index, and Motion Photo / micro
 * video trailers declared in XMP.
 *
 * Other containers (otherAccounted): ICO / CUR image entries (BMP or PNG), PSD sections (colour mode data,
 * image resources, layer and mask data with its compressed channels, image data), BMP header, ICC profile
 * of V4 / V5 headers and the pixel array, TIFF / DNG strips, tiles, sub-IFDs and JPEG thumbnails, RIFF
 * (WebP / WAV / AVI) chunks, GIF blocks, MIDI tracks, PDF object streams.
 */
const at = (b, o, s) => { for (let i = 0; i < s.length; i++) if (b[o + i] !== s.charCodeAt(i)) return false; return true; };
const u16be = (b, o) => (b[o] << 8) | b[o + 1];

function tiffReader(b, base) {
  const le = b[base] === 0x49;
  const u16 = (o) => (le ? b[base + o] | (b[base + o + 1] << 8) : (b[base + o] << 8) | b[base + o + 1]);
  const u32 = (o) => (le ? (b[base + o] | (b[base + o + 1] << 8) | (b[base + o + 2] << 16) | (b[base + o + 3] << 24)) >>> 0 : ((b[base + o] << 24) | (b[base + o + 1] << 16) | (b[base + o + 2] << 8) | b[base + o + 3]) >>> 0);
  return { u16, u32 };
}

function jpegAccounted(b) {
  const ranges = [];
  let o = 2, eoi = -1, appTexts = '';
  while (o + 4 <= b.length) {
    if (b[o] !== 0xff) { o++; continue; }
    const m = b[o + 1];
    if (m === 0xd8 || m === 0x01 || (m >= 0xd0 && m <= 0xd7) || m === 0xff) { o += m === 0xff ? 1 : 2; continue; }
    if (m === 0xd9) { eoi = o + 2; break; }
    const len = u16be(b, o + 2);
    const end = Math.min(b.length, o + 2 + len);
    if ((m >= 0xe0 && m <= 0xef) || m === 0xfe) {
      let role = m === 0xfe ? 'comment' : `APP${m - 0xe0}`;
      if (m === 0xe1 && at(b, o + 4, 'Exif\0')) role = 'EXIF (TIFF header, IFDs, thumbnail)';
      else if (m === 0xe1 && at(b, o + 4, 'http://ns.adobe.com/xap/1.0/')) role = 'XMP';
      else if (m === 0xe1 && at(b, o + 4, 'http://ns.adobe.com/xmp/extension/')) role = 'extended XMP';
      else if (m === 0xe2 && at(b, o + 4, 'ICC_PROFILE')) role = 'ICC profile';
      else if (m === 0xe2 && at(b, o + 4, 'MPF\0')) role = 'MPF index';
      else if (m === 0xed && at(b, o + 4, 'Photoshop 3.0')) role = 'Photoshop resources';
      else if (m === 0xe0 && at(b, o + 4, 'JFIF')) role = 'JFIF (incl. thumbnail)';
      ranges.push({ start: o, end, role });
      if (role === 'XMP' || role === 'extended XMP') appTexts += new TextDecoder('latin1').decode(b.subarray(o + 4, end));
      // MPF: secondary images (offsets relative to the MPF TIFF header)
      if (role === 'MPF index') {
        try {
          const base = o + 8, t = tiffReader(b, base);
          const ifd = t.u32(4); const n = t.u16(ifd);
          for (let i = 0; i < n; i++) {
            const e = ifd + 2 + i * 12;
            if (t.u16(e) === 0xb002) {
              const count = t.u32(e + 4) / 16, off = t.u32(e + 8);
              for (let k = 0; k < count; k++) {
                const ent = off + k * 16, size = t.u32(ent + 4), rel = t.u32(ent + 8);
                if (rel > 0 && size > 0) ranges.push({ start: base + rel, end: Math.min(b.length, base + rel + size), role: `MPF image ${k + 1} (declared in the MPF index)` });
              }
            }
          }
        } catch (e) { /* malformed MPF: nothing accounted */ }
      }
    }
    if (m === 0xda) {
      // entropy-coded data until the next marker that is not RST / stuffing
      let p = end;
      while (p + 1 < b.length) { if (b[p] === 0xff && b[p + 1] !== 0 && !(b[p + 1] >= 0xd0 && b[p + 1] <= 0xd7)) break; p++; }
      ranges.push({ start: o, end: p, role: 'scan data' });
      o = p; continue;
    }
    o = end;
  }
  // Motion Photo / micro video declared in XMP: the trailer at the end of the file.
  let mv = /MicroVideoOffset="(\d+)"/.exec(appTexts);
  if (mv) { const n = +mv[1]; if (n > 0 && n <= b.length) ranges.push({ start: b.length - n, end: b.length, role: 'Motion Photo video (declared in XMP)' }); }
  for (const m2 of appTexts.matchAll(/Item:Semantic="(?:MotionPhoto|GainMap)"[^>]*?Item:Length="(\d+)"/g)) { const n = +m2[1]; if (n > 0 && n <= b.length) ranges.push({ start: b.length - n, end: b.length, role: 'Motion Photo item (declared in XMP)' }); }
  // Samsung SEF trailer, parsed from its tail: ... data blocks ... "SEFH" version count entries[count]
  // (u16 0, u16 type, u32 distance back from SEFH, u32 length), u32 directory length, "SEFT".
  const L = b.length;
  const s4 = (o) => String.fromCharCode(b[o], b[o + 1], b[o + 2], b[o + 3]);
  const u32l = (o) => (b[o] | (b[o + 1] << 8) | (b[o + 2] << 16) | (b[o + 3] << 24)) >>> 0;
  if (eoi > 0 && L > eoi + 24 && s4(L - 4) === 'SEFT') {
    const dirLen = u32l(L - 8), h = L - 8 - dirLen;
    let start = -1, names = [];
    if (h >= eoi && s4(h) === 'SEFH') {
      const n = u32l(h + 8);
      if (n > 0 && n < 512 && h + 12 + n * 12 <= L - 8) {
        start = h; let ok = true;
        for (let k = 0; k < n; k++) {
          const e = h + 12 + k * 12, back = u32l(e + 4), len = u32l(e + 8), at0 = h - back;
          if (at0 < eoi || at0 + len > h) { ok = false; break; }
          start = Math.min(start, at0);
          const nl = u32l(at0 + 4); if (nl > 0 && nl < 128 && at0 + 8 + nl <= h) names.push(String.fromCharCode(...b.subarray(at0 + 8, at0 + 8 + nl)).replace(/[^\x20-\x7e]/g, ''));
        }
        if (!ok) start = -1;
      }
    }
    if (start >= 0) {
      const mp4 = b[eoi + 4] === 0x66 && b[eoi + 5] === 0x74 && b[eoi + 6] === 0x79 && b[eoi + 7] === 0x70;
      if (!ranges.some((r) => /Motion Photo/.test(r.role))) ranges.push({ start: mp4 ? eoi : start, end: L, role: mp4 ? 'Motion Photo video (Samsung SEF trailer)' : `Samsung SEF trailer (${names.slice(0, 4).join(', ') || 'directory'})` });
    } else if (!ranges.some((r) => /Motion Photo/.test(r.role)) && b[eoi + 4] === 0x66 && b[eoi + 5] === 0x74 && b[eoi + 6] === 0x79 && b[eoi + 7] === 0x70) {
      // vendor files without a well-formed directory: MP4 right after EOI and an SEFH marker near the end
      let hh = -1; for (let p = L - 8; p >= Math.max(eoi, L - 65536); p--) if (s4(p) === 'SEFH') { hh = p; break; }
      if (hh >= eoi) ranges.push({ start: eoi, end: L, role: 'Motion Photo video (Samsung SEF trailer)' });
    }
  }
  return { ranges, eoi };
}


const u16le = (b, o) => b[o] | (b[o + 1] << 8);
const u32le = (b, o) => (b[o] | (b[o + 1] << 8) | (b[o + 2] << 16) | (b[o + 3] << 24)) >>> 0;
const u32be = (b, o) => ((b[o] << 24) | (b[o + 1] << 16) | (b[o + 2] << 8) | b[o + 3]) >>> 0;

function otherAccounted(b) {
  const L = b.length, R = [];
  // allow: carver types that fit the declared role (anything else inside the range is still reported)
  const add = (start, len, role, allow) => { if (len > 0 && start >= 0 && start < L) R.push({ start, end: Math.min(L, start + len), role, allow }); };
  // ICO / CUR: ICONDIR + entries (size, offset) -> BMP or PNG images
  if (L > 22 && b[0] === 0 && b[1] === 0 && (b[2] === 1 || b[2] === 2) && b[3] === 0) {
    const n = u16le(b, 4);
    if (n > 0 && n < 256 && 6 + n * 16 <= L) {
      let ok = true; const ents = [];
      for (let i = 0; i < n; i++) { const e = 6 + i * 16, size = u32le(b, e + 8), off = u32le(b, e + 12); if (off < 6 + n * 16 || off + size > L + 1) { ok = false; break; } ents.push([off, size]); }
      if (ok) { add(0, 6 + n * 16, 'ICO directory'); for (const [off, size] of ents) add(off, size, `${b[2] === 2 ? 'CUR' : 'ICO'} image entry (${at(b, off + 1, 'PNG') ? 'PNG' : 'BMP'})`, /PNG|BMP|ZLIB/); return { ranges: R, logicalEnd: Math.max(...ents.map(([o, s]) => o + s)) }; }
    }
  }
  // PSD / PSB
  if (at(b, 0, '8BPS') && L > 26) {
    const psb = u16be(b, 4) === 2; let o = 26;
    const sec = (role, lenBytes) => { const len = lenBytes === 8 ? u32be(b, o) * 4294967296 + u32be(b, o + 4) : u32be(b, o); add(o, lenBytes + len, role, /ZLIB|JPEG|TIFF/); o += lenBytes + len; };
    add(0, 26, 'PSD header');
    sec('PSD colour mode data', 4); sec('PSD image resources', 4); sec('PSD layer and mask data (incl. compressed channels)', psb ? 8 : 4);
    for (const r of R) r.allow = /ZLIB|JPEG|TIFF/; // resources hold a JPEG thumbnail; channels may be zip-compressed
    if (o < L) add(o, L - o, 'PSD image data', /ZLIB/);
    return { ranges: R, logicalEnd: L };
  }
  // BMP: header, palette, pixel array, V5 ICC profile
  if (at(b, 0, 'BM') && L > 54) {
    const off = u32le(b, 10), dib = u32le(b, 14);
    add(0, off, 'BMP headers and palette');
    const w = Math.abs(u32le(b, 18) | 0), h = Math.abs(u32le(b, 22) | 0), bpp = u16le(b, 28), comp = u32le(b, 30);
    const imgSize = u32le(b, 34) || (comp === 0 ? Math.floor((w * bpp + 31) / 32) * 4 * h : 0);
    add(off, imgSize || L - off, 'BMP pixel array', /^$/);
    let end = off + (imgSize || 0);
    if (dib >= 124) { const pd = u32le(b, 14 + 112), ps = u32le(b, 14 + 116); if (ps && 14 + pd + ps <= L) { add(14 + pd, ps, 'ICC profile (BMP V5 header)', /^$/); end = Math.max(end, 14 + pd + ps); } }
    return { ranges: R, logicalEnd: Math.max(end, off) };
  }
  // TIFF / DNG: strips, tiles, JPEG thumbnail, sub-IFDs, EXIF / GPS IFDs
  if (at(b, 0, 'II*\0') || at(b, 0, 'MM\0*')) {
    const t = tiffReader(b, 0); const seen = new Set(); const q = [t.u32(4)]; let maxEnd = 8;
    const SZ = [0, 1, 1, 2, 4, 8, 1, 1, 2, 4, 8, 4, 8, 4];
    while (q.length && seen.size < 64) {
      const ifd = q.shift(); if (!ifd || seen.has(ifd) || ifd + 2 > L) continue; seen.add(ifd);
      const n = t.u16(ifd); if (n > 4096 || ifd + 2 + n * 12 > L) continue;
      add(ifd, 2 + n * 12 + 4, 'TIFF IFD');
      const vals = {};
      for (let i = 0; i < n; i++) {
        const e = ifd + 2 + i * 12, tag = t.u16(e), type = t.u16(e + 2), cnt = t.u32(e + 4), size = (SZ[type] || 1) * cnt;
        const vo = size > 4 ? t.u32(e + 8) : e + 8;
        if (size > 4) add(vo, size, `TIFF tag ${tag} value`, /JPEG|TIFF|ICC/);
        const read = (k) => (type === 3 ? t.u16(vo + k * 2) : t.u32(vo + k * 4));
        if ([273, 279, 324, 325, 513, 514].includes(tag)) vals[tag] = Array.from({ length: Math.min(cnt, 65536) }, (_, k) => read(k));
        if ([330, 34665, 34853, 40965].includes(tag)) for (let k = 0; k < Math.min(cnt, 64); k++) q.push(cnt === 1 && size <= 4 ? t.u32(e + 8) : read(k));
      }
      const pairs = [[273, 279, 'TIFF strip'], [324, 325, 'TIFF tile'], [513, 514, 'TIFF JPEG thumbnail']];
      for (const [a, c, role] of pairs) if (vals[a] && vals[c]) vals[a].forEach((o2, k) => { add(o2, vals[c][k] || 0, role, /JPEG|ZLIB/); maxEnd = Math.max(maxEnd, o2 + (vals[c][k] || 0)); });
      const nx = t.u32(ifd + 2 + n * 12); if (nx) q.push(nx);
    }
    return { ranges: R, logicalEnd: null };
  }
  // RIFF (WebP / WAV / AVI): every chunk inside the declared size
  if (at(b, 0, 'RIFF') && L > 12) {
    const end = Math.min(L, 8 + u32le(b, 4)); let o = 12; add(0, 12, 'RIFF header');
    while (o + 8 <= end) { const id = String.fromCharCode(b[o], b[o + 1], b[o + 2], b[o + 3]), sz = u32le(b, o + 4); if (!/^[\x20-\x7e]{4}$/.test(id)) break; add(o, 8 + sz + (sz & 1), `RIFF "${id.trim()}" chunk`, /^(VP8|VP8L|ALPH|ICCP|EXIF|XMP|fmt|data)$/.test(id.trim()) ? /TIFF|JPEG/ : /^$/); o += 8 + sz + (sz & 1); }
    return { ranges: R, logicalEnd: end };
  }
  // MIDI: header and track chunks
  if (at(b, 0, 'MThd')) {
    let o = 0; while (o + 8 <= L && /^MT(hd|rk)$/.test(String.fromCharCode(b[o], b[o + 1], b[o + 2], b[o + 3]))) { const sz = u32be(b, o + 4); add(o, 8 + sz, o ? 'MIDI track' : 'MIDI header'); o += 8 + sz; }
    return { ranges: R, logicalEnd: o };
  }
  // PDF: object streams (images and fonts inside are declared content)
  if (at(b, 0, '%PDF-')) {
    const s = new TextDecoder('latin1').decode(b.subarray(0, Math.min(L, 64 << 20)));
    const re = /\bstream\r?\n/g; let m;
    while ((m = re.exec(s))) { const st = m.index + m[0].length; const en = s.indexOf('endstream', st); if (en < 0) break; add(st, en - st, 'PDF object stream', /JPEG|ZLIB|TIFF|PNG/); re.lastIndex = en + 9; }
    return { ranges: R, logicalEnd: null };
  }
  return { ranges: [], logicalEnd: null };
}

/** @returns {{ ranges: [{start,end,role}], logicalEnd: number|null }} */
export function accountedRanges(bytes) {
  const b = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  if (b.length > 3 && b[0] === 0xff && b[1] === 0xd8) {
    const r = jpegAccounted(b);
    // The logical end includes declared secondary images and trailers that follow EOI contiguously.
    let end = r.eoi;
    if (end > 0) {
      const after = r.ranges.filter((x) => x.start >= r.eoi - 2).sort((x, y) => x.start - y.start);
      for (const x of after) { if (x.start <= end + 16) end = Math.max(end, x.end); }
    }
    return { ranges: r.ranges, logicalEnd: end > 0 ? end : null };
  }
  try { return otherAccounted(b); } catch (e) { return { ranges: [], logicalEnd: null }; }
}

/** Role of the accounted range that fully contains [start, start+len), or null. */
export function accountedRole(acc, start, len, type) {
  for (const r of acc.ranges) if (start >= r.start && start + Math.max(1, len) <= r.end + 2 && r.role !== 'scan data' && !(r.allow && type && !r.allow.test(type))) return r.role;
  return null;
}
