// Value view and compare for the Graph Inspector (pure; loadable in Node).
// A value is a string or a pipeline bytes value ({ kind: 'bytes', bytes }).

const enc = new TextEncoder();
const isBytesVal = (v) => !!v && typeof v === 'object' && v.kind === 'bytes' && v.bytes instanceof Uint8Array;

/** The exact bytes of a value (text as UTF-8). */
export function valueBytes(v) {
  if (v == null) return new Uint8Array();
  if (isBytesVal(v)) return v.bytes;
  if (v instanceof Uint8Array) return v;
  return enc.encode(typeof v === 'string' ? v : String(v));
}

const hex2 = (b) => b.toString(16).padStart(2, '0');

export function toHex(bytes, spaced = true) {
  let out = '';
  for (let i = 0; i < bytes.length; i++) out += (spaced && i ? (i % 16 ? ' ' : '\n') : '') + hex2(bytes[i]);
  return out;
}
export function toBase64(bytes) {
  let s = '';
  for (let i = 0; i < bytes.length; i++) s += String.fromCharCode(bytes[i]);
  return typeof btoa === 'function' ? btoa(s) : Buffer.from(s, 'binary').toString('base64');
}
export function toHexdump(bytes, max = 4096) {
  const n = Math.min(bytes.length, max);
  const lines = [];
  for (let off = 0; off < n; off += 16) {
    const row = bytes.subarray(off, Math.min(off + 16, n));
    const h = Array.from(row, hex2).join(' ').padEnd(47, ' ');
    const a = Array.from(row, (b) => (b >= 0x20 && b < 0x7f ? String.fromCharCode(b) : '.')).join('');
    lines.push(`${off.toString(16).padStart(8, '0')}  ${h}  ${a}`);
  }
  if (bytes.length > max) lines.push(`... ${bytes.length - max} more bytes`);
  return lines.join('\n');
}

/** Default view: text for text values, hex for bytes. */
export function defaultView(v) { return isBytesVal(v) || v instanceof Uint8Array ? 'hex' : 'text'; }

/** Text for a view mode: 'text' | 'hex' | 'base64' | 'hexdump'. Large values are capped (shown size noted by the caller). */
export function renderValue(v, mode, cap = 200000) {
  if (v == null) return '';
  const bytes = valueBytes(v);
  if (mode === 'hex') return toHex(bytes.length > cap ? bytes.subarray(0, cap) : bytes);
  if (mode === 'base64') return toBase64(bytes.length > cap ? bytes.subarray(0, cap) : bytes);
  if (mode === 'hexdump') return toHexdump(bytes, Math.min(cap, 65536));
  if (typeof v === 'string') return v.length > cap ? v.slice(0, cap) : v;
  return new TextDecoder('utf-8', { fatal: false }).decode(bytes.length > cap ? bytes.subarray(0, cap) : bytes);
}

/**
 * Byte compare: { equal, lenA, lenB, offset (first difference or -1),
 * a, b (bytes at the offset or null) }.
 */
export function compareValues(va, vb) {
  const a = valueBytes(va); const b = valueBytes(vb);
  const n = Math.min(a.length, b.length);
  let off = -1;
  for (let i = 0; i < n; i++) if (a[i] !== b[i]) { off = i; break; }
  if (off < 0 && a.length !== b.length) off = n;
  return { equal: off < 0, lenA: a.length, lenB: b.length, offset: off, a: off >= 0 && off < a.length ? a[off] : null, b: off >= 0 && off < b.length ? b[off] : null };
}

/** One-line summary of a compare result. */
export function compareSummary(r) {
  if (r.equal) return `equal (${r.lenA.toLocaleString('en-US')} bytes)`;
  const at = `differs at offset ${r.offset} (0x${r.offset.toString(16)})`;
  const vals = `${r.a == null ? 'end' : `0x${hex2(r.a)}`} vs ${r.b == null ? 'end' : `0x${hex2(r.b)}`}`;
  return `${at}: ${vals}; lengths ${r.lenA.toLocaleString('en-US')} / ${r.lenB.toLocaleString('en-US')} bytes`;
}

/** Hex window around an offset for side-by-side display. */
export function hexWindow(v, offset, radius = 16) {
  const b = valueBytes(v);
  const start = Math.max(0, offset - radius);
  return { start, hex: toHex(b.subarray(start, Math.min(b.length, offset + radius)), true).replace(/\n/g, ' ') };
}
