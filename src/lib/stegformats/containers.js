import { trimEndNul, trimEndNulOrSpace } from '../util/trimEnd.js';
/**
 * Media container structure for steganalysis (byte-in / object-out, pure JS).
 *
 *   detectContentKind(bytes)  - content-based type detection (image / audio /
 *                               video / text / file) with a format name
 *   mp3Structure(bytes)       - ID3v2 (all frames, padding, oversized/private/
 *                               APIC/GEOB/COMM), MPEG frame walk with junk
 *                               regions, data before the first / after the last
 *                               frame, Xing/Info/VBRI/LAME header, per-frame
 *                               header-bit statistics, ID3v1, APEv2
 *   mpegHeaderBits(bytes, which) - the private / padding / copyright / original
 *                               bit of every frame packed into bytes
 *   oggStructure(bytes)       - pages with CRC check, codec, comment header
 *   flacStructure(bytes)      - metadata blocks (PADDING contents, APPLICATION,
 *                               VORBIS_COMMENT, PICTURE ...)
 *   mp4Structure(bytes)       - atom tree (free/skip/udta/meta/ilst/covr/mdat)
 *   ebmlStructure(bytes)      - WebM / Matroska top level, tracks, attachments
 *   iffStructure(bytes)       - AIFF / AIFC chunks
 *   mediaStructure(bytes)     - dispatch by detected format
 *
 * Every parser returns { format, items: [{offset, type, length, status, note}],
 * texts: [{kind, key, value, offset}], regions: [{label, offset, length}],
 * trailing: {offset, length} | null, ... } and never throws on malformed input
 * (problems become 'status' flags), so the UI can render tables directly.
 */

const latin1 = new TextDecoder('latin1');
const utf8 = new TextDecoder('utf-8');
const utf16le = new TextDecoder('utf-16le');
const utf16be = new TextDecoder('utf-16be');

const str = (b, s, e) => latin1.decode(b.subarray(Math.max(0, s), Math.min(b.length, e)));
const u16be = (b, o) => (b[o] << 8) | b[o + 1];
const u32be = (b, o) => ((b[o] << 24) | (b[o + 1] << 16) | (b[o + 2] << 8) | b[o + 3]) >>> 0;
const u32le = (b, o) => (b[o] | (b[o + 1] << 8) | (b[o + 2] << 16) | (b[o + 3] << 24)) >>> 0;
const syncsafe = (b, o) => ((b[o] & 0x7f) << 21) | ((b[o + 1] & 0x7f) << 14) | ((b[o + 2] & 0x7f) << 7) | (b[o + 3] & 0x7f);
const at = (b, o, s) => { for (let i = 0; i < s.length; i++) if (b[o + i] !== s.charCodeAt(i)) return false; return true; };
const clip = (s, n = 300) => (s.length > n ? s.slice(0, n) + '...' : s);

// ---------------------------------------------------------------------------
// MPEG audio frame header
// ---------------------------------------------------------------------------
const BITRATES = {
  // [version][layer] -> kbps table (index 1..14)
  1: { 1: [0, 32, 64, 96, 128, 160, 192, 224, 256, 288, 320, 352, 384, 416, 448], 2: [0, 32, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320, 384], 3: [0, 32, 40, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320] },
  2: { 1: [0, 32, 48, 56, 64, 80, 96, 112, 128, 144, 160, 176, 192, 224, 256], 2: [0, 8, 16, 24, 32, 40, 48, 56, 64, 80, 96, 112, 128, 144, 160], 3: [0, 8, 16, 24, 32, 40, 48, 56, 64, 80, 96, 112, 128, 144, 160] },
};
const RATES = { 1: [44100, 48000, 32000], 2: [22050, 24000, 16000], 25: [11025, 12000, 8000] };

/** Parse a 4-byte MPEG audio frame header at offset o, or null. */
export function mpegHeader(b, o) {
  if (o + 4 > b.length || b[o] !== 0xff || (b[o + 1] & 0xe0) !== 0xe0) return null;
  const vbits = (b[o + 1] >> 3) & 3; // 0 = 2.5, 2 = 2, 3 = 1
  const lbits = (b[o + 1] >> 1) & 3; // 1 = III, 2 = II, 3 = I
  if (vbits === 1 || lbits === 0) return null;
  const version = vbits === 3 ? 1 : vbits === 2 ? 2 : 25;
  const layer = 4 - lbits;
  const brIdx = b[o + 2] >> 4, srIdx = (b[o + 2] >> 2) & 3;
  if (brIdx === 0 || brIdx === 15 || srIdx === 3) return null;
  const bitrate = BITRATES[version === 1 ? 1 : 2][layer][brIdx];
  const sampleRate = RATES[version][srIdx];
  const padding = (b[o + 2] >> 1) & 1;
  const privateBit = b[o + 2] & 1;
  const channelMode = b[o + 3] >> 6;
  const copyright = (b[o + 3] >> 3) & 1;
  const original = (b[o + 3] >> 2) & 1;
  const emphasis = b[o + 3] & 3;
  const protectedCrc = (b[o + 1] & 1) === 0;
  let length;
  if (layer === 1) length = (Math.floor((12 * bitrate * 1000) / sampleRate) + padding) * 4;
  else if (layer === 3 && version !== 1) length = Math.floor((72 * bitrate * 1000) / sampleRate) + padding;
  else length = Math.floor((144 * bitrate * 1000) / sampleRate) + padding;
  if (length < 21) return null;
  return { version, layer, bitrate, sampleRate, padding, privateBit, channelMode, copyright, original, emphasis, protectedCrc, length };
}

function isMp3Start(b, o) {
  const h = mpegHeader(b, o);
  if (!h) return false;
  const h2 = mpegHeader(b, o + h.length);
  return !!(h2 && h2.version === h.version && h2.layer === h.layer && h2.sampleRate === h.sampleRate);
}

// ---------------------------------------------------------------------------
// Content kind detection
// ---------------------------------------------------------------------------
function isMostlyText(b) {
  if (b.length === 0) return false;
  const n = Math.min(b.length, 65536);
  let text;
  try { text = new TextDecoder('utf-8', { fatal: true }).decode(b.subarray(0, n)); } catch (e) {
    // a cut multi-byte char at the window end is fine
    if (n < b.length) { try { text = new TextDecoder('utf-8', { fatal: true }).decode(b.subarray(0, n - 4)); } catch (e2) { return false; } } else return false;
  }
  let bad = 0, total = 0;
  for (const ch of text) {
    total++;
    const c = ch.codePointAt(0);
    if ((c < 0x20 && c !== 9 && c !== 10 && c !== 13) || c === 0x7f) bad++;
  }
  return total > 0 && bad / total < 0.02;
}

/** Walk MP4 boxes far enough to see whether any track handler is 'vide'. */
function mp4HasVideo(b) {
  let found = false;
  const walk = (s, e, depth) => {
    let o = s;
    while (o + 8 <= e && !found && depth < 8) {
      let size = u32be(b, o); const type = str(b, o + 4, o + 8); let hdr = 8;
      if (size === 1 && o + 16 <= e) { size = Number((BigInt(u32be(b, o + 8)) << 32n) | BigInt(u32be(b, o + 12))); hdr = 16; }
      if (size === 0) size = e - o;
      if (size < hdr || o + size > e + 8) break;
      if (type === 'hdlr' && o + hdr + 12 <= e && str(b, o + hdr + 8, o + hdr + 12) === 'vide') found = true;
      if (['moov', 'trak', 'mdia'].includes(type)) walk(o + hdr, Math.min(e, o + size), depth + 1);
      o += size;
    }
  };
  walk(0, b.length, 0);
  return found;
}

/**
 * Detect what a byte buffer is from its content (never from a file name).
 * @returns {{ kind: 'image'|'audio'|'video'|'text'|'file', format: string, mime: string }}
 */
export function detectContentKind(bytes) {
  const b = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  const r = (kind, format, mime) => ({ kind, format, mime });
  if (b.length >= 8 && b[0] === 0x89 && at(b, 1, 'PNG')) return r('image', 'PNG', 'image/png');
  if (b.length >= 3 && b[0] === 0xff && b[1] === 0xd8 && b[2] === 0xff) return r('image', 'JPEG', 'image/jpeg');
  if (at(b, 0, 'GIF8')) return r('image', 'GIF', 'image/gif');
  if (at(b, 0, 'RIFF') && at(b, 8, 'WEBP')) return r('image', 'WebP', 'image/webp');
  if (at(b, 0, 'MThd') || (at(b, 0, 'RIFF') && at(b, 8, 'RMID'))) return r('midi', 'MIDI', 'audio/midi');
  if (at(b, 0, 'Extended Module: ')) return r('tracker', 'XM module', 'audio/xm');
  if (at(b, 0, 'IMPM')) return r('tracker', 'IT module', 'audio/it');
  if (b.length > 48 && at(b, 44, 'SCRM')) return r('tracker', 'S3M module', 'audio/s3m');
  if (b.length > 1084 && /^(M\.K\.|M!K!|M&K!|FLT4|FLT8|[4-8]CHN|CD81|OKTA|OCTA)$/.test(str(b, 1080, 1084))) return r('tracker', 'MOD module', 'audio/mod');
  if (at(b, 0, 'RIFF') && at(b, 8, 'WAVE')) return r('audio', 'WAV', 'audio/wav');
  if (at(b, 0, 'RIFF') && at(b, 8, 'AVI ')) return r('video', 'AVI', 'video/x-msvideo');
  if (at(b, 0, 'BM') && b.length > 26 && u32le(b, 2) <= b.length + 1024 && u32le(b, 10) < b.length) return r('image', 'BMP', 'image/bmp');
  if ((at(b, 0, 'II*\0') || at(b, 0, 'MM\0*'))) return r('image', 'TIFF', 'image/tiff');
  if (at(b, 4, 'ftyp')) {
    const brand = str(b, 8, 12);
    if (/^(avif|avis|heic|heix|mif1)$/.test(brand)) return r('image', brand.toUpperCase(), 'image/' + (brand.startsWith('avi') ? 'avif' : 'heic'));
    if (mp4HasVideo(b)) return r('video', brand.trim() === 'qt' ? 'QuickTime' : `MP4 (${brand.trim()})`, brand.trim() === 'qt' ? 'video/quicktime' : 'video/mp4');
    return r('audio', `M4A / MP4 audio (${brand.trim()})`, 'audio/mp4');
  }
  if (at(b, 0, '\x1a\x45\xdf\xa3')) {
    const s = ebmlStructure(b);
    const doc = s.docType || 'matroska';
    if (s.tracks && s.tracks.some((t) => t.type === 1)) return r('video', doc === 'webm' ? 'WebM' : 'Matroska', doc === 'webm' ? 'video/webm' : 'video/x-matroska');
    return r('audio', doc === 'webm' ? 'WebM audio' : 'Matroska audio', doc === 'webm' ? 'audio/webm' : 'audio/x-matroska');
  }
  if (at(b, 0, 'OggS')) {
    const head = str(b, 28, 64);
    if (head.includes('theora')) return r('video', 'Ogg Theora', 'video/ogg');
    if (head.includes('OpusHead')) return r('audio', 'Ogg Opus', 'audio/ogg');
    if (head.includes('FLAC')) return r('audio', 'Ogg FLAC', 'audio/ogg');
    return r('audio', 'Ogg Vorbis', 'audio/ogg');
  }
  if (at(b, 0, 'fLaC')) return r('audio', 'FLAC', 'audio/flac');
  if (at(b, 0, 'FORM') && (at(b, 8, 'AIFF') || at(b, 8, 'AIFC'))) return r('audio', at(b, 8, 'AIFC') ? 'AIFF-C' : 'AIFF', 'audio/aiff');
  if (at(b, 0, 'ID3')) return r('audio', 'MP3 (ID3v2)', 'audio/mpeg');
  if (at(b, 0, 'FLV\x01')) return r('video', 'FLV', 'video/x-flv');
  if (b.length > 188 * 3 && b[0] === 0x47 && b[188] === 0x47 && b[376] === 0x47) return r('video', 'MPEG-TS', 'video/mp2t');
  if (b.length >= 4 && b[0] === 0xff && (b[1] & 0xf6) === 0xf0) return r('audio', 'AAC (ADTS)', 'audio/aac');
  for (let o = 0; o < Math.min(b.length, 4096); o++) if (b[o] === 0xff && isMp3Start(b, o)) return r('audio', 'MP3', 'audio/mpeg');
  if (isMostlyText(b)) return r('text', 'Text', 'text/plain');
  return r('file', 'Unknown binary', 'application/octet-stream');
}

// ---------------------------------------------------------------------------
// ID3v2
// ---------------------------------------------------------------------------
function decodeId3Text(enc, data) {
  try {
    if (enc === 0) return trimEndNul(latin1.decode(data));
    if (enc === 3) return trimEndNul(utf8.decode(data));
    if (enc === 1) {
      if (data[0] === 0xfe && data[1] === 0xff) return trimEndNul(utf16be.decode(data.subarray(2)));
      if (data[0] === 0xff && data[1] === 0xfe) return trimEndNul(utf16le.decode(data.subarray(2)));
      return trimEndNul(utf16le.decode(data));
    }
    if (enc === 2) return trimEndNul(utf16be.decode(data));
  } catch (e) { /* fall through */ }
  return latin1.decode(data);
}

function terminator(data, from, enc) {
  if (enc === 1 || enc === 2) { for (let i = from; i + 1 < data.length; i += 2) if (data[i] === 0 && data[i + 1] === 0) return [i, i + 2]; return [data.length, data.length]; }
  const i = data.indexOf(0, from); return i < 0 ? [data.length, data.length] : [i, i + 1];
}

const ID3_NAMES = {
  TIT2: 'title', TPE1: 'artist', TALB: 'album', TYER: 'year', TDRC: 'date', TCON: 'genre', TRCK: 'track', TENC: 'encoded by', TSSE: 'encoder settings',
  COMM: 'comment', TXXX: 'user text', WXXX: 'user URL', APIC: 'attached picture', GEOB: 'general encapsulated object', PRIV: 'private frame',
  USLT: 'lyrics', SYLT: 'synced lyrics', UFID: 'unique file id', POPM: 'popularimeter', PCNT: 'play counter', MCDI: 'music CD id', ENCR: 'encryption method', AENC: 'audio encryption', LINK: 'linked info',
};

/** Parse an ID3v2 tag at offset 0. Returns null if none. */
export function parseId3v2(b) {
  if (!at(b, 0, 'ID3') || b.length < 10) return null;
  const major = b[3], minor = b[4], flags = b[5];
  const size = syncsafe(b, 6);
  const end = 10 + size + ((flags & 0x10) ? 10 : 0);
  const res = { major, minor, flags, size, end, frames: [], texts: [], paddingStart: null, paddingLength: 0, paddingNonZero: 0, problems: [] };
  if (flags & 0x80) res.problems.push('unsynchronisation flag set');
  let o = 10;
  if (flags & 0x40) { // extended header
    const ext = major === 4 ? syncsafe(b, o) : u32be(b, o) + 4;
    o += ext;
  }
  const tagEnd = Math.min(b.length, 10 + size);
  const idLen = major === 2 ? 3 : 4;
  const hdrLen = major === 2 ? 6 : 10;
  const walk = (o, tagEnd, depth, parent) => {
  while (o + hdrLen <= tagEnd) {
    if (b[o] === 0) break; // padding
    const id = str(b, o, o + idLen);
    if (!/^[A-Z0-9]{3,4}$/.test(id)) { res.problems.push(`invalid frame id at offset ${o}`); break; }
    let fsize;
    if (major === 2) fsize = (b[o + 3] << 16) | (b[o + 4] << 8) | b[o + 5];
    else if (major === 4) fsize = syncsafe(b, o + 4);
    else fsize = u32be(b, o + 4);
    const fflags = major === 2 ? 0 : u16be(b, o + 8);
    const dStart = o + hdrLen;
    const oversized = dStart + fsize > tagEnd;
    // A "frame" whose size runs past the tag is almost always non-zero bytes
    // stored in the padding area: report it as padding content, not a frame.
    if (oversized) { res.problems.push(`bytes at ${o} look like frame "${id}" but its size (${fsize}) runs past the tag - treated as padding content`); break; }
    const data = b.subarray(dStart, Math.min(tagEnd, dStart + fsize));
    const fr = { offset: o, id, size: fsize, flags: fflags, oversized, name: ID3_NAMES[id] || (id[0] === 'T' ? 'text frame' : id[0] === 'W' ? 'URL frame' : 'frame'), note: '', dataOffset: dStart };
    if (parent) fr.parent = parent;
    try {
      if ((id === 'CHAP' || id === 'CTOC') && depth < 2) {
        // ID3v2 chapters: element ID, then (CHAP) 4 x u32 times / (CTOC) flags, count, child IDs; then embedded frames.
        let p = data.indexOf(0); p = p < 0 ? data.length : p + 1;
        if (id === 'CHAP') p += 16; else { const cnt = data[p + 1]; p += 2; for (let k = 0; k < cnt && p < data.length; k++) { const z = data.indexOf(0, p); p = z < 0 ? data.length : z + 1; } }
        fr.note = `${id === 'CHAP' ? 'chapter' : 'table of contents'} "${latin1.decode(data.subarray(0, Math.max(0, data.indexOf(0))))}"`;
        res.frames.push(fr);
        if (dStart + p < dStart + fsize) walk(dStart + p, Math.min(tagEnd, dStart + fsize), depth + 1, id);
        o = dStart + fsize; continue;
      }
      if (id === 'TXXX' || id === 'WXXX') {
        const enc = data[0]; const [d1, d2] = terminator(data, 1, enc);
        const desc = decodeId3Text(enc, data.subarray(1, d1)); const val = id === 'WXXX' ? trimEndNul(latin1.decode(data.subarray(d2))) : decodeId3Text(enc, data.subarray(d2));
        fr.note = `"${desc}" = ${clip(val)}`; res.texts.push({ kind: id, key: desc, value: val, offset: o });
      } else if (id[0] === 'T') {
        const val = decodeId3Text(data[0], data.subarray(1)); fr.note = clip(val); res.texts.push({ kind: id, key: fr.name, value: val, offset: o });
      } else if (id[0] === 'W') {
        const val = trimEndNul(latin1.decode(data)); fr.note = clip(val); res.texts.push({ kind: id, key: fr.name, value: val, offset: o });
      } else if (id === 'COMM' || id === 'USLT') {
        const enc = data[0]; const lang = str(data, 1, 4); const [d1, d2] = terminator(data, 4, enc);
        const desc = decodeId3Text(enc, data.subarray(4, d1)); const val = decodeId3Text(enc, data.subarray(d2));
        fr.note = `[${lang}] "${desc}" = ${clip(val)}`; res.texts.push({ kind: id, key: `${lang} ${desc}`.trim(), value: val, offset: o });
      } else if (id === 'APIC' || id === 'PIC') {
        const enc = data[0]; let p = 1; let mime;
        if (id === 'PIC') { mime = str(data, 1, 4); p = 4; } else { const z = data.indexOf(0, 1); mime = str(data, 1, z); p = z + 1; }
        const ptype = data[p]; const [d1, d2] = terminator(data, p + 1, enc);
        const desc = decodeId3Text(enc, data.subarray(p + 1, d1));
        fr.payload = { offset: dStart + d2, length: data.length - d2 };
        fr.note = `${mime}, picture type ${ptype}, "${desc}", ${data.length - d2} bytes of image data`;
      } else if (id === 'GEOB') {
        const enc = data[0]; const z = data.indexOf(0, 1); const mime = str(data, 1, z);
        const [f1, f2] = terminator(data, z + 1, enc); const fname = decodeId3Text(enc, data.subarray(z + 1, f1));
        const [g1, g2] = terminator(data, f2, enc); const desc = decodeId3Text(enc, data.subarray(f2, g1));
        fr.payload = { offset: dStart + g2, length: data.length - g2 };
        fr.note = `${mime || 'no mime'}, file "${fname}", "${desc}", ${data.length - g2} bytes`;
      } else if (id === 'PRIV' || id === 'UFID') {
        const z = data.indexOf(0); const owner = str(data, 0, z < 0 ? data.length : z);
        fr.payload = { offset: dStart + (z < 0 ? data.length : z + 1), length: data.length - (z < 0 ? data.length : z + 1) };
        fr.note = `owner "${clip(owner, 80)}", ${fr.payload.length} bytes`;
      } else {
        fr.payload = { offset: dStart, length: data.length };
        fr.note = `${data.length} bytes`;
      }
    } catch (e) { fr.note = 'could not decode frame body'; }
    if (oversized) fr.note += ' - declared size runs past the end of the tag';
    if (fflags & (major === 4 ? 0x0004 : 0x0040)) fr.note += ' - encrypted flag';
    if (fflags & (major === 4 ? 0x0008 : 0x0080)) fr.note += ' - compressed flag';
    res.frames.push(fr);
    if (oversized) break;
    o = dStart + fsize;
  }
  return o;
  };
  o = walk(o, tagEnd, 0, null);
  if (o < tagEnd) {
    res.paddingStart = o; res.paddingLength = tagEnd - o;
    for (let i = o; i < tagEnd; i++) if (b[i] !== 0) res.paddingNonZero++;
  }
  return res;
}

// ---------------------------------------------------------------------------
// MP3
// ---------------------------------------------------------------------------
/**
 * Full MP3 structure: ID3v2, frame walk, junk regions, Xing/LAME, header-bit
 * statistics, ID3v1 / APEv2 / Lyrics3 at the end.
 */
export function mp3Structure(bytes) {
  const b = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  const items = [], texts = [], regions = [];
  const id3 = parseId3v2(b);
  let audioStart = 0;
  if (id3) {
    items.push({ offset: 0, type: `ID3v2.${id3.major}.${id3.minor}`, length: id3.end, status: id3.problems.length ? 'unknown' : 'ok', note: `${id3.frames.length} frames${id3.problems.length ? ' - ' + id3.problems.join('; ') : ''}` });
    for (const f of id3.frames) items.push({ offset: f.offset, type: `  ${f.id}`, length: f.size + 10, status: f.oversized ? 'truncated' : (['PRIV', 'GEOB', 'ENCR', 'AENC'].includes(f.id) ? 'unknown' : 'ok'), note: `${f.name}: ${f.note}`, payload: f.payload });
    if (id3.paddingLength) {
      items.push({ offset: id3.paddingStart, type: '  padding', length: id3.paddingLength, status: id3.paddingNonZero ? 'bad-crc' : 'ok', note: id3.paddingNonZero ? `${id3.paddingNonZero} non-zero bytes inside tag padding (padding should be all zeros)` : 'all zeros' });
      if (id3.paddingNonZero) regions.push({ label: 'Non-zero ID3v2 padding', offset: id3.paddingStart, length: id3.paddingLength });
    }
    texts.push(...id3.texts);
    audioStart = id3.end;
  }
  // End tags: ID3v1 (last 128 bytes), APEv2 footer, Lyrics3
  let audioEnd = b.length;
  const endTags = [];
  if (b.length >= 128 && at(b, b.length - 128, 'TAG')) {
    const o = b.length - 128;
    const f = (s, e) => trimEndNulOrSpace(latin1.decode(b.subarray(o + s, o + e)));
    const comment = b[o + 125] === 0 && b[o + 126] !== 0 ? f(97, 125) : f(97, 127);
    endTags.push({ offset: o, type: 'ID3v1', length: 128, status: 'ok', note: `title "${f(3, 33)}", artist "${f(33, 63)}", album "${f(63, 93)}", year "${f(93, 97)}", comment "${comment}"${b[o + 125] === 0 && b[o + 126] !== 0 ? `, track ${b[o + 126]}` : ''}` });
    texts.push({ kind: 'ID3v1', key: 'comment', value: comment, offset: o + 97 }, { kind: 'ID3v1', key: 'title', value: f(3, 33), offset: o + 3 });
    audioEnd = o;
  }
  if (audioEnd >= 32 && at(b, audioEnd - 32, 'APETAGEX')) {
    const tagSize = u32le(b, audioEnd - 32 + 12);
    const start = audioEnd - tagSize - ((b[audioEnd - 32 + 23] & 0x80) ? 32 : 0);
    endTags.push({ offset: Math.max(0, start), type: 'APEv2', length: audioEnd - Math.max(0, start), status: 'ok', note: `${u32le(b, audioEnd - 32 + 16)} items` });
    audioEnd = Math.max(audioStart, start);
  }
  if (audioEnd >= 15 && str(b, audioEnd - 9, audioEnd) === 'LYRICS200') {
    const len = parseInt(str(b, audioEnd - 15, audioEnd - 9), 10) || 0;
    endTags.push({ offset: audioEnd - 15 - len, type: 'Lyrics3v2', length: len + 15, status: 'ok', note: `${len} bytes` });
    audioEnd -= len + 15;
  }
  let endTagsSkip = 0;
  // Frame walk
  const stats = { frames: 0, padding: 0, private: 0, copyright: 0, original: 0, crc: 0, bitrates: {}, modes: {}, versions: new Set(), sampleRates: new Set() };
  let o = audioStart, firstFrame = -1, lastFrameEnd = -1, junkBytes = 0;
  const junk = [];
  const frameOffsets = [];
  while (o < audioEnd) {
    const h = mpegHeader(b, o);
    if (h && o + h.length <= audioEnd + 1) {
      if (firstFrame < 0) {
        if (!isMp3Start(b, o) && o + h.length < audioEnd) { o++; continue; }
        firstFrame = o;
      }
      stats.frames++; frameOffsets.push(o);
      stats.padding += h.padding; stats.private += h.privateBit; stats.copyright += h.copyright; stats.original += h.original; stats.crc += h.protectedCrc ? 1 : 0;
      stats.bitrates[h.bitrate] = (stats.bitrates[h.bitrate] || 0) + 1;
      stats.modes[h.channelMode] = (stats.modes[h.channelMode] || 0) + 1;
      stats.versions.add(`MPEG-${h.version === 25 ? '2.5' : h.version} Layer ${['', 'I', 'II', 'III'][h.layer]}`); stats.sampleRates.add(h.sampleRate);
      o += h.length; lastFrameEnd = Math.min(o, audioEnd);
      continue;
    }
    if (firstFrame < 0) { o++; continue; }
    // lost sync: find the next run of two valid frames
    const start = o;
    let n = o + 1;
    while (n < audioEnd && !(b[n] === 0xff && isMp3Start(b, n))) n++;
    if (n >= audioEnd) break; // rest is after the last frame
    junk.push({ offset: start, length: n - start }); junkBytes += n - start;
    o = n;
  }
  if (firstFrame < 0) { firstFrame = audioStart; lastFrameEnd = audioStart; }
  const before = firstFrame - audioStart;
  if (before > 0) { items.push({ offset: audioStart, type: 'data before first frame', length: before, status: 'bad-crc', note: 'bytes between the tag and the first MPEG frame' }); regions.push({ label: 'Before first frame', offset: audioStart, length: before }); }
  // Xing / Info / VBRI / LAME in the first frame
  let xing = null;
  if (stats.frames) {
    const h = mpegHeader(b, firstFrame);
    const sideInfo = h.version === 1 ? (h.channelMode === 3 ? 17 : 32) : (h.channelMode === 3 ? 9 : 17);
    const xo = firstFrame + 4 + sideInfo;
    if (at(b, xo, 'Xing') || at(b, xo, 'Info')) {
      const fl = u32be(b, xo + 4); let p = xo + 8; const x = { tag: str(b, xo, xo + 4) };
      if (fl & 1) { x.frames = u32be(b, p); p += 4; }
      if (fl & 2) { x.bytes = u32be(b, p); p += 4; }
      if (fl & 4) p += 100;
      if (fl & 8) p += 4;
      if (/^(LAME|Lavc|Lavf|L3.9|GOGO)/.test(str(b, p, p + 4))) x.encoder = str(b, p, p + 9).replace(/\0.*$/, '');
      xing = x;
    } else if (at(b, firstFrame + 36, 'VBRI')) xing = { tag: 'VBRI', bytes: u32be(b, firstFrame + 36 + 10), frames: u32be(b, firstFrame + 36 + 14) };
  }
  if (stats.frames) {
    items.push({ offset: firstFrame, type: 'MPEG frames', length: lastFrameEnd - firstFrame, status: junk.length ? 'unknown' : 'ok', note: `${stats.frames} frames, ${[...stats.versions].join(', ')}, ${[...stats.sampleRates].join('/')} Hz${xing ? `, ${xing.tag} header${xing.encoder ? ' (' + xing.encoder + ')' : ''}${xing.frames != null ? `, declares ${xing.frames} frames` : ''}` : ''}${junk.length ? ` - ${junk.length} junk region(s) between frames, ${junkBytes} bytes` : ''}` });
  }
  for (const j of junk) { items.push({ offset: j.offset, type: 'junk between frames', length: j.length, status: 'bad-crc', note: 'sync lost: bytes that are not part of any frame' }); regions.push({ label: `Junk at ${j.offset}`, offset: j.offset, length: j.length }); }
  if (xing && xing.frames != null && stats.frames && Math.abs(xing.frames - (stats.frames - 1)) > 2 && Math.abs(xing.frames - stats.frames) > 2) {
    items.push({ offset: firstFrame, type: 'frame count mismatch', length: 0, status: 'unknown', note: `${xing.tag} header declares ${xing.frames} frames, walk found ${stats.frames}` });
  }
  // An ID3v1 / APEv2 / Lyrics3 trailer right after the last frame is part of the file even when
  // more data follows it (data appended after the tag): appended data starts after the trailer.
  if (stats.frames && lastFrameEnd > 0 && audioEnd > lastFrameEnd) {
    let q = lastFrameEnd, moved = true;
    while (moved && q < audioEnd) {
      moved = false;
      if (at(b, q, 'APETAGEX') && q + 32 <= audioEnd) { const sz = u32le(b, q + 12); const len = ((b[q + 23] & 0x80) ? 32 : 0) + sz; if (len > 0 && q + len <= audioEnd) { endTags.push({ offset: q, type: 'APEv2', length: len, status: 'ok', note: 'tag after the last frame' }); q += len; moved = true; continue; } }
      if (at(b, q, 'LYRICSBEGIN')) { const e = latin1.decode(b.subarray(q, Math.min(audioEnd, q + 1048576))).indexOf('LYRICS200'); if (e > 0) { endTags.push({ offset: q, type: 'Lyrics3v2', length: e + 9, status: 'ok', note: 'tag after the last frame' }); q += e + 9; moved = true; continue; } }
      if (at(b, q, 'TAG') && q + 128 <= audioEnd) { const f = (s0, e0) => trimEndNulOrSpace(latin1.decode(b.subarray(q + s0, q + e0))); endTags.push({ offset: q, type: 'ID3v1', length: 128, status: 'ok', note: `title "${f(3, 33)}", comment "${f(97, 127)}"` }); texts.push({ kind: 'ID3v1', key: 'comment', value: f(97, 127), offset: q + 97 }); q += 128; moved = true; }
    }
    if (q > lastFrameEnd) { endTagsSkip = q; }
  }
  const dataStart = endTagsSkip > 0 ? endTagsSkip : lastFrameEnd;
  const after = audioEnd - dataStart;
  let trailing = null;
  if (stats.frames && after > 0) {
    items.push({ offset: dataStart, type: 'data after last frame', length: after, status: 'bad-crc', note: dataStart > lastFrameEnd ? 'bytes after the final MPEG frame and its end tag' : 'bytes after the final MPEG frame (before any end tag)' });
    trailing = { offset: dataStart, length: after };
    regions.push({ label: 'After last frame', offset: dataStart, length: after });
  }
  items.push(...endTags);
  return {
    format: 'MP3', items, texts, regions, trailing, id3, xing, frameOffsets, endFound: true, endOffset: trailing ? trailing.offset : b.length,
    stats: {
      frames: stats.frames, padding: stats.padding, private: stats.private, copyright: stats.copyright, original: stats.original, crc: stats.crc,
      bitrates: stats.bitrates, modes: stats.modes, versions: [...stats.versions], sampleRates: [...stats.sampleRates], junkBytes,
    },
  };
}

/**
 * Pack one header bit of every MP3 frame into bytes (MSB-first).
 * which: 'private' | 'padding' | 'copyright' | 'original'
 */
export function mpegHeaderBits(bytes, frameOffsets, which) {
  const b = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  const out = new Uint8Array(Math.floor(frameOffsets.length / 8));
  for (let i = 0; i < out.length * 8; i++) {
    const o = frameOffsets[i];
    const bit = which === 'padding' ? (b[o + 2] >> 1) & 1 : which === 'copyright' ? (b[o + 3] >> 3) & 1 : which === 'original' ? (b[o + 3] >> 2) & 1 : b[o + 2] & 1;
    out[i >> 3] |= bit << (7 - (i & 7));
  }
  return out;
}

// ---------------------------------------------------------------------------
// Ogg
// ---------------------------------------------------------------------------
let OGG_CRC = null;
function oggCrc(b, s, e, crcOff) {
  if (!OGG_CRC) {
    OGG_CRC = new Uint32Array(256);
    for (let i = 0; i < 256; i++) { let r = i << 24; for (let k = 0; k < 8; k++) r = (r & 0x80000000) ? ((r << 1) ^ 0x04c11db7) : (r << 1); OGG_CRC[i] = r >>> 0; }
  }
  let c = 0;
  for (let i = s; i < e; i++) { const v = (i >= crcOff && i < crcOff + 4) ? 0 : b[i]; c = ((c << 8) ^ OGG_CRC[((c >>> 24) ^ v) & 0xff]) >>> 0; }
  return c >>> 0;
}

function parseVorbisComment(b, o, end, texts, kind) {
  try {
    const vlen = u32le(b, o); const vendor = utf8.decode(b.subarray(o + 4, o + 4 + vlen));
    texts.push({ kind, key: 'vendor', value: vendor, offset: o });
    let p = o + 4 + vlen; const n = u32le(b, p); p += 4;
    for (let i = 0; i < n && p + 4 <= end; i++) {
      const l = u32le(b, p); const s = utf8.decode(b.subarray(p + 4, Math.min(end, p + 4 + l)));
      const eq = s.indexOf('=');
      texts.push({ kind, key: eq > 0 ? s.slice(0, eq) : '(no key)', value: eq > 0 ? s.slice(eq + 1) : s, offset: p });
      p += 4 + l;
    }
    return n;
  } catch (e) { return 0; }
}

export function oggStructure(bytes) {
  const b = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  const items = [], texts = [], regions = [];
  let o = 0, pages = 0, badCrc = 0, codec = '', lastEnd = 0;
  const streams = new Set();
  const commentPages = [];
  while (o + 27 <= b.length) {
    if (!at(b, o, 'OggS')) {
      const n = (() => { for (let i = o + 1; i + 4 <= b.length; i++) if (at(b, i, 'OggS')) return i; return -1; })();
      if (n < 0) break;
      items.push({ offset: o, type: 'junk between pages', length: n - o, status: 'bad-crc', note: 'bytes outside any Ogg page' });
      regions.push({ label: `Junk at ${o}`, offset: o, length: n - o });
      o = n; continue;
    }
    const htype = b[o + 5]; const serial = u32le(b, o + 14); const seq = u32le(b, o + 18);
    const nseg = b[o + 26]; let body = 0;
    for (let i = 0; i < nseg; i++) body += b[o + 27 + i];
    const end = o + 27 + nseg + body;
    if (end > b.length) { items.push({ offset: o, type: 'OggS page', length: b.length - o, status: 'truncated', note: 'page runs past end of file' }); lastEnd = b.length; break; }
    const crcOk = oggCrc(b, o, end, o + 22) === u32le(b, o + 22);
    if (!crcOk) badCrc++;
    streams.add(serial);
    const bs = o + 27 + nseg;
    let note = `serial ${serial.toString(16)}, page ${seq}${htype & 2 ? ', first' : ''}${htype & 4 ? ', last' : ''}, ${body} bytes`;
    if (htype & 2) {
      const h = str(b, bs, bs + 8);
      if (h.startsWith('\x01vorbis')) codec = 'Vorbis'; else if (h.startsWith('OpusHead')) codec = 'Opus'; else if (h.startsWith('\x7fFLAC')) codec = 'FLAC'; else if (h.includes('theora')) codec = codec || 'Theora';
      note += `, codec header ${JSON.stringify(h.replace(/[^\x20-\x7e]/g, '.'))}`;
    }
    if (str(b, bs, bs + 7) === '\x03vorbis') { const n = parseVorbisComment(b, bs + 7, end, texts, 'Vorbis comment'); note += `, comment header (${n} comments)`; commentPages.push(o); }
    if (str(b, bs, bs + 8) === 'OpusTags') { const n = parseVorbisComment(b, bs + 8, end, texts, 'OpusTags'); note += `, OpusTags (${n} comments)`; commentPages.push(o); }
    // page list is long: keep header pages, bad pages and the last page
    if (pages < 3 || !crcOk || (htype & 4) || commentPages.includes(o)) items.push({ offset: o, type: 'OggS page', length: end - o, status: crcOk ? 'ok' : 'bad-crc', note });
    pages++; o = end; lastEnd = end;
  }
  items.unshift({ offset: 0, type: `Ogg ${codec || 'stream'}`, length: lastEnd, status: badCrc ? 'bad-crc' : 'ok', note: `${pages} pages, ${streams.size} logical stream(s)${badCrc ? `, ${badCrc} page CRC errors` : ''} (header, comment, CRC-failing and final pages listed)` });
  const trailing = lastEnd < b.length ? { offset: lastEnd, length: b.length - lastEnd } : null;
  return { format: `Ogg ${codec}`.trim(), items, texts, regions, trailing, endFound: true, endOffset: lastEnd, badCrc, size: b.length };
}

// ---------------------------------------------------------------------------
// FLAC
// ---------------------------------------------------------------------------
const FLAC_BLOCKS = ['STREAMINFO', 'PADDING', 'APPLICATION', 'SEEKTABLE', 'VORBIS_COMMENT', 'CUESHEET', 'PICTURE'];
export function flacStructure(bytes) {
  const b = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  const items = [], texts = [], regions = [];
  let o = 0;
  const id3 = parseId3v2(b);
  if (id3) { items.push({ offset: 0, type: `ID3v2.${id3.major} (before fLaC)`, length: id3.end, status: 'unknown', note: `${id3.frames.length} frames - a tag in front of a FLAC stream is non-standard` }); texts.push(...id3.texts); o = id3.end; }
  if (!at(b, o, 'fLaC')) return { format: 'FLAC', items: [...items, { offset: o, type: '?', length: 0, status: 'unknown', note: 'no fLaC marker' }], texts, regions, trailing: null };
  items.push({ offset: o, type: 'fLaC', length: 4, status: 'ok', note: 'stream marker' });
  o += 4;
  let info = null, last = false;
  while (!last && o + 4 <= b.length) {
    last = (b[o] & 0x80) !== 0; const t = b[o] & 0x7f; const len = (b[o + 1] << 16) | (b[o + 2] << 8) | b[o + 3];
    const s = o + 4, e = Math.min(b.length, s + len);
    let note = `${len} bytes`, status = t < FLAC_BLOCKS.length ? 'ok' : 'unknown';
    if (t === 0 && len >= 18) {
      const sr = (b[s + 10] << 12) | (b[s + 11] << 4) | (b[s + 12] >> 4); const ch = ((b[s + 12] >> 1) & 7) + 1; const bps = (((b[s + 12] & 1) << 4) | (b[s + 13] >> 4)) + 1;
      info = { sampleRate: sr, channels: ch, bits: bps }; note = `${sr} Hz, ${ch} channel(s), ${bps}-bit`;
    } else if (t === 1) {
      let nz = 0; for (let i = s; i < e; i++) if (b[i]) nz++;
      if (nz) { status = 'bad-crc'; note += ` - ${nz} non-zero bytes in PADDING (should be all zeros)`; regions.push({ label: 'Non-zero FLAC padding', offset: s, length: e - s }); } else note += ', all zeros';
    } else if (t === 2) {
      note = `application id "${str(b, s, s + 4)}", ${len - 4} bytes of data`; status = 'unknown'; regions.push({ label: `APPLICATION ${str(b, s, s + 4)}`, offset: s + 4, length: Math.max(0, e - s - 4) });
    } else if (t === 4) {
      const n = parseVorbisComment(b, s, e, texts, 'Vorbis comment'); note = `${n} comments`;
    } else if (t === 6) {
      const ptype = u32be(b, s); const ml = u32be(b, s + 4); const mime = str(b, s + 8, s + 8 + ml); const dl = u32be(b, s + 8 + ml); const desc = utf8.decode(b.subarray(s + 12 + ml, s + 12 + ml + dl));
      const dataLenPos = s + 12 + ml + dl + 16; const plen = u32be(b, dataLenPos);
      note = `${mime}, picture type ${ptype}, "${desc}", ${plen} bytes`;
      regions.push({ label: `PICTURE "${desc || mime}"`, offset: dataLenPos + 4, length: plen });
    }
    if (s + len > b.length) status = 'truncated';
    items.push({ offset: o, type: FLAC_BLOCKS[t] || `block type ${t}`, length: len + 4, status, note });
    o = s + len;
  }
  items.push({ offset: o, type: 'audio frames', length: b.length - o, status: 'ok', note: info ? `${info.sampleRate} Hz, ${info.channels} ch, ${info.bits}-bit` : '' });
  // ID3v1 at the end
  let trailing = null;
  if (b.length >= 128 && at(b, b.length - 128, 'TAG')) { items.push({ offset: b.length - 128, type: 'ID3v1', length: 128, status: 'unknown', note: 'ID3v1 tag appended to FLAC' }); trailing = { offset: b.length - 128, length: 128 }; }
  return { format: 'FLAC', items, texts, regions, trailing, info, endFound: false, note: 'FLAC has no end marker; appended files are found by the embedded-file carver.' };
}

// ---------------------------------------------------------------------------
// MP4 / M4A / MOV
// ---------------------------------------------------------------------------
const MP4_CONTAINERS = new Set(['moov', 'trak', 'mdia', 'minf', 'stbl', 'udta', 'edts', 'dinf', 'ilst', 'mvex', 'moof', 'traf', 'sinf', 'schi']);
export function mp4Structure(bytes) {
  const b = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  const items = [], texts = [], regions = [];
  let topEnd = 0;
  const walk = (s, e, depth, parent) => {
    let o = s;
    while (o + 8 <= e) {
      let size = u32be(b, o); const type = str(b, o + 4, o + 8); let hdr = 8;
      if (size === 1) { size = Number((BigInt(u32be(b, o + 8)) << 32n) | BigInt(u32be(b, o + 12))); hdr = 16; }
      if (size === 0) size = e - o;
      const printable = /^[\x20-\x7e\xa9]{4}$/.test(type);
      if (size < hdr || !printable) { items.push({ offset: o, type: '?'.padStart(depth * 2 + 1), length: e - o, status: 'unknown', note: 'unparseable box - remaining bytes' }); if (depth === 0) topEnd = o; return; }
      const end = o + size;
      let status = end > b.length ? 'truncated' : 'ok', note = '';
      if (type === 'free' || type === 'skip' || type === 'wide') {
        let nz = 0; for (let i = o + hdr; i < Math.min(end, b.length); i++) if (b[i]) nz++;
        note = nz ? `${nz} non-zero bytes in a filler box` : 'filler, all zeros'; if (nz) { status = 'bad-crc'; regions.push({ label: `${type} box at ${o}`, offset: o + hdr, length: Math.min(end, b.length) - o - hdr }); }
      } else if (type === 'ftyp') note = `brand ${str(b, o + 8, o + 12)}, compatible ${str(b, o + 16, end).match(/.{4}/g)?.join(' ') || ''}`;
      else if (type === 'hdlr') note = `handler ${str(b, o + hdr + 8, o + hdr + 12)}`;
      else if (type === 'mdat') note = 'media data';
      else if (type === 'uuid') { note = 'vendor extension box'; status = 'unknown'; regions.push({ label: `uuid box at ${o}`, offset: o + hdr + 16, length: Math.max(0, size - hdr - 16) }); }
      else if (parent === 'ilst') {
        // ilst item -> 'data' child: 4 type + 4 locale + payload
        const d = o + hdr;
        if (str(b, d + 4, d + 8) === 'data') {
          const dsz = u32be(b, d); const dtype = u32be(b, d + 8) & 0xffffff; const payload = b.subarray(d + 16, Math.min(b.length, d + dsz));
          if (dtype === 1) { const v = utf8.decode(payload); note = clip(v); texts.push({ kind: 'iTunes', key: type, value: v, offset: o }); }
          else if (type === 'covr') {
            // covr may hold several 'data' boxes (front, back, ...): each is one picture.
            const pics = []; let q = d;
            while (q + 16 <= Math.min(end, b.length)) { const qs = u32be(b, q); if (qs < 16 || str(b, q + 4, q + 8) !== 'data') break; pics.push([q + 16, Math.min(b.length, q + qs) - q - 16]); q += qs; }
            for (const [po, pl] of pics) regions.push({ label: 'Cover art', offset: po, length: pl });
            note = `cover art, ${pics.map((x) => x[1]).join(' + ')} bytes`;
          }
          else note = `${payload.length} bytes (type ${dtype})`;
        } else if (type === '----') {
          note = 'freeform item';
          const sub = []; let p = o + hdr;
          while (p + 8 <= end) { const ss = u32be(b, p); const st = str(b, p + 4, p + 8); if (ss < 8) break; if (st === 'name' || st === 'data') sub.push(utf8.decode(b.subarray(p + (st === 'data' ? 16 : 12), p + ss))); p += ss; }
          if (sub.length) { texts.push({ kind: 'iTunes freeform', key: sub[0], value: sub.slice(1).join(' '), offset: o }); note = `"${sub[0]}" = ${clip(sub.slice(1).join(' '))}`; }
        }
      }
      items.push({ offset: o, type: '  '.repeat(depth) + type, length: size, status, note });
      if (MP4_CONTAINERS.has(type)) walk(o + hdr, Math.min(end, e), depth + 1, type);
      else if (type === 'meta') walk(o + hdr + 4, Math.min(end, e), depth + 1, 'meta');
      o = end;
      if (depth === 0) topEnd = Math.min(o, b.length);
    }
  };
  walk(0, b.length, 0, '');
  const trailing = topEnd < b.length ? { offset: topEnd, length: b.length - topEnd } : null;
  return { format: 'MP4 / M4A / MOV', items, texts, regions, trailing, endFound: true, endOffset: topEnd, size: b.length };
}

// ---------------------------------------------------------------------------
// EBML (WebM / Matroska)
// ---------------------------------------------------------------------------
function vint(b, o, keepMarker) {
  const first = b[o]; if (first === undefined || first === 0) return null;
  let len = 1; while (len <= 8 && !(first & (0x80 >> (len - 1)))) len++;
  if (len > 8 || o + len > b.length) return null;
  let v = keepMarker ? first : first & (0xff >> len);
  let allOnes = (first & (0xff >> len)) === (0xff >> len);
  for (let i = 1; i < len; i++) { v = v * 256 + b[o + i]; if (b[o + i] !== 0xff) allOnes = false; }
  return { value: v, len, unknown: !keepMarker && allOnes };
}
const EBML_NAMES = {
  0x1a45dfa3: 'EBML header', 0x18538067: 'Segment', 0x114d9b74: 'SeekHead', 0x1549a966: 'Info', 0x1654ae6b: 'Tracks', 0x1f43b675: 'Cluster',
  0x1c53bb6b: 'Cues', 0x1941a469: 'Attachments', 0x1043a770: 'Chapters', 0x1254c367: 'Tags', 0xec: 'Void', 0xae: 'TrackEntry', 0x61a7: 'AttachedFile',
};
export function ebmlStructure(bytes) {
  const b = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  const items = [], texts = [], regions = [], tracks = [], attachments = [];
  let docType = '';
  const children = (s, e, fn) => {
    let o = s;
    while (o < e) {
      const id = vint(b, o, true); if (!id) break;
      const sz = vint(b, o + id.len, false); if (!sz) break;
      const ds = o + id.len + sz.len; const de = sz.unknown ? e : Math.min(b.length, ds + sz.value);
      if (fn(id.value, ds, de, o, sz.unknown) === false) break;
      o = de;
    }
    return o;
  };
  let end = children(0, b.length, (id, ds, de, o, unknown) => {
    const name = EBML_NAMES[id] || `0x${id.toString(16)}`;
    if (id === 0x1a45dfa3) children(ds, de, (cid, cs, ce) => { if (cid === 0x4282) docType = str(b, cs, ce); });
    items.push({ offset: o, type: name, length: de - o, status: EBML_NAMES[id] ? 'ok' : 'unknown', note: id === 0x1a45dfa3 ? `doc type ${docType}` : unknown ? 'unknown size (live stream)' : '' });
    if (id === 0x18538067) {
      children(ds, de, (sid, ss, se, so) => {
        const sname = EBML_NAMES[sid] || `0x${sid.toString(16)}`;
        let note = '';
        if (sid === 0x1654ae6b) children(ss, se, (tid, ts, te) => { if (tid === 0xae) { const t = {}; children(ts, te, (fid, fs, fe) => { if (fid === 0x83) t.type = b[fs]; if (fid === 0x86) t.codec = str(b, fs, fe); if (fid === 0x536e) t.name = utf8.decode(b.subarray(fs, fe)); }); tracks.push(t); } });
        if (sid === 0x1654ae6b) note = tracks.map((t) => `${t.type === 1 ? 'video' : t.type === 2 ? 'audio' : t.type === 17 ? 'subtitle' : 'type ' + t.type} ${t.codec || ''}`).join(', ');
        if (sid === 0x1941a469) {
          children(ss, se, (aid, as, ae) => { if (aid === 0x61a7) { const a = {}; children(as, ae, (fid, fs, fe) => { if (fid === 0x466e) a.name = utf8.decode(b.subarray(fs, fe)); if (fid === 0x4660) a.mime = str(b, fs, fe); if (fid === 0x465c) { a.offset = fs; a.length = fe - fs; } }); attachments.push(a); if (a.offset != null) regions.push({ label: `Attachment "${a.name}"`, offset: a.offset, length: a.length }); } });
          note = `${attachments.length} attached file(s): ${attachments.map((a) => `${a.name} (${a.mime}, ${a.length} bytes)`).join(', ')}`;
        }
        if (sid === 0x1254c367) {
          children(ss, se, (tid, ts, te) => children(ts, te, (sid2, s2, e2) => { if (sid2 === 0x67c8) { let k = '', v = ''; children(s2, e2, (fid, fs, fe) => { if (fid === 0x45a3) k = utf8.decode(b.subarray(fs, fe)); if (fid === 0x4487) v = utf8.decode(b.subarray(fs, fe)); }); texts.push({ kind: 'Matroska tag', key: k, value: v, offset: s2 }); } }));
        }
        if (sid !== 0x1f43b675 || items.filter((x) => x.type.includes('Cluster')).length < 3) items.push({ offset: so, type: `  ${sname}`, length: se - so, status: EBML_NAMES[sid] ? (sid === 0x1941a469 ? 'unknown' : 'ok') : 'unknown', note });
      });
    }
  });
  const trailing = end < b.length ? { offset: end, length: b.length - end } : null;
  return { format: docType === 'webm' ? 'WebM' : 'Matroska', docType, items, texts, regions, tracks, attachments, trailing, endFound: true, endOffset: end, size: b.length };
}

// ---------------------------------------------------------------------------
// AIFF / AIFC
// ---------------------------------------------------------------------------
export function iffStructure(bytes) {
  const b = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  const items = [], texts = [], regions = [];
  const formSize = u32be(b, 4);
  items.push({ offset: 0, type: `FORM ${str(b, 8, 12)}`, length: formSize + 8, status: formSize + 8 > b.length ? 'truncated' : 'ok', note: '' });
  // Logical end: 8 + FORM size plus the IFF pad byte; bytes after it are appended data.
  let o = 12; const end = Math.min(b.length, formSize + 8 + (formSize & 1));
  while (o + 8 <= end) {
    const id = str(b, o, o + 4); const size = u32be(b, o + 4);
    let note = '';
    if (id === 'COMM') note = `${u16be(b, o + 8)} channel(s), ${u32be(b, o + 10)} frames, ${u16be(b, o + 14)}-bit`;
    if (['NAME', 'AUTH', '(c) ', 'ANNO'].includes(id)) { const v = latin1.decode(b.subarray(o + 8, o + 8 + size)); note = clip(v); texts.push({ kind: id, key: id, value: v, offset: o }); }
    items.push({ offset: o, type: `  ${id}`, length: size + 8, status: /^[\x20-\x7e]{4}$/.test(id) ? 'ok' : 'unknown', note });
    o += 8 + size + (size & 1);
  }
  const trailing = end < b.length ? { offset: end, length: b.length - end } : null;
  return { format: 'AIFF', items, texts, regions, trailing, endFound: true, endOffset: end, size: b.length };
}

/** Structure for any supported media container, or null. */
export function mediaStructure(bytes) {
  const b = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  try {
    if (at(b, 0, 'OggS')) return oggStructure(b);
    if (at(b, 4, 'ftyp') || at(b, 4, 'moov') || at(b, 4, 'mdat') || at(b, 4, 'free') || at(b, 4, 'wide')) return mp4Structure(b);
    if (at(b, 0, '\x1a\x45\xdf\xa3')) return ebmlStructure(b);
    if (at(b, 0, 'FORM') && (at(b, 8, 'AIFF') || at(b, 8, 'AIFC'))) return iffStructure(b);
    if (at(b, 0, 'fLaC') || (at(b, 0, 'ID3') && (() => { const t = parseId3v2(b); return t && at(b, t.end, 'fLaC'); })())) return flacStructure(b);
    const k = detectContentKind(b);
    if (k.format.startsWith('MP3')) return mp3Structure(b);
  } catch (e) {
    return { format: 'unknown', items: [], texts: [], regions: [], trailing: null, error: e.message };
  }
  return null;
}

/**
 * Native sample rate of a compressed audio file when it can be read from the
 * headers (MP3 frame, FLAC STREAMINFO, Ogg Vorbis/Opus id header, MP4 'mp4a'
 * sample entry), else null. Lets the browser decode without resampling.
 */
export function nativeSampleRate(bytes) {
  const b = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  try {
    const flacAt = at(b, 0, 'fLaC') ? 0 : (() => { const t = parseId3v2(b); return t && at(b, t.end, 'fLaC') ? t.end : -1; })();
    if (flacAt >= 0) { const s = flacAt + 8; return (b[s + 10] << 12) | (b[s + 11] << 4) | (b[s + 12] >> 4); }
    if (at(b, 0, 'OggS')) {
      const nseg = b[26]; const bs = 27 + nseg;
      if (str(b, bs, bs + 7) === '\x01vorbis') return u32le(b, bs + 12);
      if (str(b, bs, bs + 8) === 'OpusHead') return 48000;
      if (str(b, bs, bs + 5) === '\x7fFLAC') { const s = bs + 13 + 4; return (b[s + 10] << 12) | (b[s + 11] << 4) | (b[s + 12] >> 4); }
    }
    if (at(b, 4, 'ftyp')) {
      for (let i = 0; i + 40 < b.length; i++) if (b[i] === 0x6d && at(b, i, 'mp4a') && b[i - 4] === 0 ) { const r = u16be(b, i + 4 + 24); if (r >= 8000 && r <= 192000) return r; }
    }
    const id3 = parseId3v2(b);
    for (let o = id3 ? id3.end : 0; o < Math.min(b.length, (id3 ? id3.end : 0) + 65536); o++) if (b[o] === 0xff && isMp3Start(b, o)) return mpegHeader(b, o).sampleRate;
  } catch (e) { /* unknown */ }
  return null;
}

/**
 * Codecs declared by a container (MP4 / MOV sample entries, Matroska / WebM
 * codec IDs, Ogg id headers) - used to say which codec a browser could not decode.
 * @returns {{ audio: string[], video: string[] }}
 */
export function mediaCodecs(bytes) {
  const b = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  const audio = new Set(), video = new Set();
  const AUD = { mp4a: 'AAC', 'ac-3': 'AC-3', 'ec-3': 'E-AC-3', Opus: 'Opus', fLaC: 'FLAC', alac: 'ALAC', samr: 'AMR-NB', sawb: 'AMR-WB', sowt: 'PCM', twos: 'PCM', lpcm: 'PCM', ipcm: 'PCM', '.mp3': 'MP3', 'mha1': 'MPEG-H' };
  const VID = { avc1: 'H.264', avc3: 'H.264', hvc1: 'H.265 / HEVC', hev1: 'H.265 / HEVC', av01: 'AV1', vp08: 'VP8', vp09: 'VP9', mp4v: 'MPEG-4 Part 2', s263: 'H.263', apcn: 'ProRes', apch: 'ProRes', jpeg: 'Motion JPEG', dvh1: 'Dolby Vision', dvhe: 'Dolby Vision' };
  const fourcc = (o) => String.fromCharCode(b[o], b[o + 1], b[o + 2], b[o + 3]);
  for (let i = 4; i + 20 < b.length; i++) {
    if (b[i] !== 0x73 || b[i + 1] !== 0x74 || b[i + 2] !== 0x73 || b[i + 3] !== 0x64) continue; // 'stsd'
    const t = fourcc(i + 16);
    if (AUD[t]) {
      let name = AUD[t];
      if (t === 'mp4a') {
        // esds objectTypeIndication: 0x40 AAC, 0x69 / 0x6B MP3
        const lim = Math.min(b.length - 8, i + 200);
        for (let k = i + 16; k < lim; k++) if (fourcc(k) === 'esds') { for (let q = k + 8; q < k + 40 && q < b.length; q++) if (b[q] === 0x04) { const oti = b[q + 2] === 0x80 ? b[q + 5] : b[q + 2]; if (oti === 0x69 || oti === 0x6b) name = 'MP3 (in MP4)'; break; } break; }
      }
      audio.add(`${name} (${t.trim()})`);
    } else if (VID[t]) video.add(`${VID[t]} (${t})`);
  }
  if (b[0] === 0x1a && b[1] === 0x45 && b[2] === 0xdf && b[3] === 0xa3) {
    const s = new TextDecoder('latin1').decode(b.subarray(0, Math.min(b.length, 1 << 20)));
    for (const m of s.matchAll(/([AV])_[A-Z0-9][A-Z0-9/_.]{1,30}/g)) (m[1] === 'A' ? audio : video).add(m[0]);
  }
  if (b[0] === 0x4f && b[1] === 0x67 && b[2] === 0x67 && b[3] === 0x53) {
    const s = new TextDecoder('latin1').decode(b.subarray(0, Math.min(b.length, 65536)));
    if (s.includes('\x01vorbis')) audio.add('Vorbis'); if (s.includes('OpusHead')) audio.add('Opus'); if (s.includes('\x7fFLAC')) audio.add('FLAC'); if (s.includes('theora')) video.add('Theora');
  }
  return { audio: [...audio], video: [...video] };
}

/** Declared pixel dimensions from the header (PNG, GIF, BMP, JPEG, WebP), without decoding. */
export function imageDims(bytes) {
  const b = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  try {
    if (b[0] === 0x89 && at(b, 1, 'PNG')) return { width: u32be(b, 16), height: u32be(b, 20) };
    if (at(b, 0, 'GIF8')) return { width: b[6] | (b[7] << 8), height: b[8] | (b[9] << 8) };
    if (at(b, 0, 'BM')) { const dv = new DataView(b.buffer, b.byteOffset, b.byteLength); return { width: Math.abs(dv.getInt32(18, true)), height: Math.abs(dv.getInt32(22, true)) }; }
    if (b[0] === 0xff && b[1] === 0xd8) {
      let o = 2;
      while (o + 9 < b.length && o < 4 * 1048576) {
        if (b[o] !== 0xff) { o++; continue; }
        const m = b[o + 1];
        if (m >= 0xc0 && m <= 0xcf && m !== 0xc4 && m !== 0xc8 && m !== 0xcc) return { width: u16be(b, o + 7), height: u16be(b, o + 5) };
        if (m === 0xd8 || m === 0x01 || (m >= 0xd0 && m <= 0xd7)) { o += 2; continue; }
        o += 2 + u16be(b, o + 2);
      }
    }
    if (at(b, 0, 'RIFF') && at(b, 8, 'WEBP')) {
      if (at(b, 12, 'VP8X')) return { width: 1 + (b[24] | (b[25] << 8) | (b[26] << 16)), height: 1 + (b[27] | (b[28] << 8) | (b[29] << 16)) };
      if (at(b, 12, 'VP8L')) { const v = b[21] | (b[22] << 8) | (b[23] << 16) | (b[24] << 24); return { width: (v & 0x3fff) + 1, height: ((v >>> 14) & 0x3fff) + 1 }; }
      if (at(b, 12, 'VP8 ')) return { width: (b[26] | (b[27] << 8)) & 0x3fff, height: (b[28] | (b[29] << 8)) & 0x3fff };
    }
  } catch (e) { /* unknown */ }
  return null;
}
