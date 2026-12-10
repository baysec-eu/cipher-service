// Value packing for the execution worker: bytes values travel as ArrayBuffers.
import { isBytesValue, makeBytesValue } from './pipeline.js';

export function packValue(v, transfer) {
  if (isBytesValue(v)) {
    const b = v.bytes;
    const whole = b.byteOffset === 0 && b.byteLength === b.buffer.byteLength;
    // transfer === null: copy (the sender keeps its value); else hand over.
    const buf = transfer && whole ? b.buffer : b.slice().buffer;
    if (transfer && !transfer.includes(buf)) transfer.push(buf);
    return { __bytes: true, buffer: buf, mime: v.mime, name: v.name, text: !!v.text };
  }
  return v;
}

export function unpackValue(v) {
  if (v && typeof v === 'object' && v.__bytes) return makeBytesValue(new Uint8Array(v.buffer), { mime: v.mime, name: v.name, text: v.text });
  return v;
}
