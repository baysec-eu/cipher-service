// Bytes: Slice / Concatenate. Input is bytes (a file or an earlier binary
// result) or text as its UTF-8 bytes; output is always bytes (Uint8Array).
// Worker-safe: no window / document access.
import { toBytes } from '../crypto/paramBytes.js';

const inputBytes = (input) => (input instanceof Uint8Array ? input
  : input instanceof ArrayBuffer ? new Uint8Array(input)
  : new TextEncoder().encode(String(input ?? '')));

function intParam(value, label, dflt) {
  if (value === undefined || value === null || String(value).trim() === '') return dflt;
  const s = String(value).trim();
  const n = /^[-+]?0x[0-9a-f]+$/i.test(s) ? (s.startsWith('-') ? -1 : 1) * parseInt(s.replace(/^[-+]/, ''), 16) : Number(s);
  if (!Number.isInteger(n)) throw new Error(`${label} must be a whole number (got "${s}")`);
  return n;
}

/** Bytes from offset (negative = from the end) for length bytes (empty = to the end). */
export function bytesSlice(input, offset = 0, length = '') {
  const b = inputBytes(input);
  let off = intParam(offset, 'Offset', 0);
  if (off < 0) off = Math.max(0, b.length + off);
  if (off > b.length) throw new Error(`Offset ${off} is past the end (${b.length} bytes)`);
  const len = intParam(length, 'Length', null);
  if (len !== null && len < 0) throw new Error('Length must be 0 or more (empty = to the end)');
  const end = len === null ? b.length : Math.min(b.length, off + len);
  return b.slice(off, end);
}

/** Input with a value appended or prepended; the value is read per its format. */
export function bytesConcat(input, value = '', format = 'text', position = 'append') {
  const b = inputBytes(input);
  const v = toBytes(value ?? '', format || 'text', 'Value');
  const out = new Uint8Array(b.length + v.length);
  if (position === 'prepend') { out.set(v, 0); out.set(b, v.length); } else { out.set(b, 0); out.set(v, b.length); }
  return out;
}
