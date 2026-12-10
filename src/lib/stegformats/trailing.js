/**
 * Where does the container end? (pure) - for "data after the end" checks on
 * every supported format: PNG IEND, JPEG EOI, GIF trailer, BMP declared size,
 * RIFF (WAV / AVI / WebP) size, PDF last %%EOF, ZIP end-of-central-directory +
 * comment, and the media walkers (MP3, Ogg, MP4, WebM, AIFF).
 */
import { chunkInspectData } from '../steganography/stegFormats.js';
import { mediaStructure } from './containers.js';

const at = (b, o, s) => { for (let i = 0; i < s.length; i++) if (b[o + i] !== s.charCodeAt(i)) return false; return true; };
const u32le = (b, o) => (b[o] | (b[o + 1] << 8) | (b[o + 2] << 16) | (b[o + 3] << 24)) >>> 0;

/** @returns {{ format, end, how } | null} end = offset just past the container. */
export function findContainerEnd(bytes) {
  const b = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  try {
    const c = chunkInspectData(b);
    if (c && c.endFound && c.endOffset != null) return { format: c.format, end: c.endOffset, how: c.format.startsWith('RIFF') ? 'RIFF chunk walk' : `${c.format} end marker` };
  } catch (e) { /* not an image container */ }
  if (at(b, 0, 'BM') && b.length > 26) {
    const size = u32le(b, 2);
    if (size > 26 && size <= b.length) return { format: 'BMP', end: size, how: 'BMP header file size' };
  }
  if (at(b, 0, '%PDF')) {
    const tail = new TextDecoder('latin1').decode(b.subarray(Math.max(0, b.length - 4 * 1048576)));
    const i = tail.lastIndexOf('%%EOF');
    if (i >= 0) {
      let end = b.length - tail.length + i + 5;
      while (end < b.length && (b[end] === 0x0d || b[end] === 0x0a)) end++;
      return { format: 'PDF', end, how: 'last %%EOF' };
    }
  }
  if (at(b, 0, 'PK\x03\x04')) {
    for (let o = b.length - 22; o >= Math.max(0, b.length - 65557); o--) {
      if (b[o] === 0x50 && at(b, o, 'PK\x05\x06')) { const clen = b[o + 20] | (b[o + 21] << 8); return { format: 'ZIP', end: o + 22 + clen, how: 'end of central directory + comment' }; }
    }
  }
  const m = mediaStructure(b);
  if (m && m.endFound !== false && (m.endOffset != null || m.trailing)) {
    const end = m.trailing ? m.trailing.offset : (m.endOffset != null ? m.endOffset : b.length);
    return { format: m.format, end, how: `${m.format} structure walk` };
  }
  return null;
}
