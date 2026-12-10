// Binary primitives shared by the WinAPI pack builder and the loader.
// Layout of every pack (before gzip):
//   "BSWA" u8 formatVersion u8 kind, string dataDate, string packVersion, payload
// kind: 1 = syscalls, 2 = exports, 3 = signature shard.
// varint = unsigned LEB128; svarint = zigzag LEB128; string = UTF-8 bytes + a 0 terminator
// (terminators compress better under deflate than length prefixes; strings never contain U+0000).

export const MAGIC = [0x42, 0x53, 0x57, 0x41]; // "BSWA"
// Data version written into every pack header and checked by the loader.
export const PACK_VERSION = '1.0';
// Date of the source dataset.
export const PACK_DATE = '2026-12-09';
export const FORMAT_VERSION = 1;
export const KIND = { syscalls: 1, exports: 2, signatures: 3 };

export class Writer {
  constructor() { this.buf = new Uint8Array(1 << 16); this.len = 0; this.enc = new TextEncoder(); }
  ensure(n) {
    if (this.len + n <= this.buf.length) return;
    let cap = this.buf.length * 2;
    while (cap < this.len + n) cap *= 2;
    const b = new Uint8Array(cap); b.set(this.buf.subarray(0, this.len)); this.buf = b;
  }
  u8(v) { this.ensure(1); this.buf[this.len++] = v & 0xff; }
  bytes(a) { this.ensure(a.length); this.buf.set(a, this.len); this.len += a.length; }
  varint(v) {
    if (!Number.isInteger(v) || v < 0) throw new Error(`varint out of range: ${v}`);
    while (v >= 0x80) { this.u8((v % 0x80) | 0x80); v = Math.floor(v / 0x80); }
    this.u8(v);
  }
  svarint(v) { this.varint(v >= 0 ? v * 2 : -v * 2 - 1); }
  str(s) {
    if (s.indexOf('\u0000') >= 0) throw new Error('string contains U+0000');
    this.bytes(this.enc.encode(s)); this.u8(0);
  }
  header(kind, date, version) { this.bytes(MAGIC); this.u8(FORMAT_VERSION); this.u8(kind); this.str(date); this.str(version); }
  result() { return this.buf.slice(0, this.len); }
}

export class Reader {
  constructor(bytes) { this.b = bytes; this.o = 0; this.dec = new TextDecoder(); }
  u8() { if (this.o >= this.b.length) throw new Error('WinAPI pack is truncated.'); return this.b[this.o++]; }
  varint() {
    let v = 0, mul = 1, byte;
    do {
      byte = this.u8();
      v += (byte & 0x7f) * mul;
      mul *= 0x80;
      if (mul > 2 ** 56) throw new Error('WinAPI pack has a malformed number.');
    } while (byte & 0x80);
    return v;
  }
  svarint() { const z = this.varint(); return z % 2 === 0 ? z / 2 : -(z + 1) / 2; }
  str() {
    const start = this.o;
    const end = this.b.indexOf(0, start);
    if (end < 0) throw new Error('WinAPI pack is truncated.');
    this.o = end + 1;
    return this.dec.decode(this.b.subarray(start, end));
  }
  header(expectKind) {
    for (let i = 0; i < 4; i++) if (this.u8() !== MAGIC[i]) throw new Error('Not a WinAPI data pack.');
    const fv = this.u8();
    if (fv !== FORMAT_VERSION) throw new Error(`Unsupported WinAPI pack format ${fv}.`);
    const kind = this.u8();
    if (expectKind && kind !== expectKind) throw new Error(`Unexpected WinAPI pack kind ${kind}.`);
    return { kind, date: this.str(), version: this.str() };
  }
}

// Front coding of a sorted string list: varint sharedPrefixLen (in UTF-16 units), string suffix.
export function writeFrontCoded(w, list) {
  w.varint(list.length);
  let prev = '';
  for (const s of list) {
    let p = 0;
    const max = Math.min(prev.length, s.length);
    while (p < max && prev.charCodeAt(p) === s.charCodeAt(p)) p++;
    // Never split a surrogate pair.
    if (p > 0 && p < s.length && s.charCodeAt(p) >= 0xdc00 && s.charCodeAt(p) <= 0xdfff) p--;
    w.varint(p);
    w.str(s.slice(p));
    prev = s;
  }
}

export function readFrontCoded(r) {
  const n = r.varint();
  const out = new Array(n);
  let prev = '';
  for (let i = 0; i < n; i++) {
    const p = r.varint();
    if (p > prev.length) throw new Error('WinAPI pack has a malformed name list.');
    const s = prev.slice(0, p) + r.str();
    out[i] = s;
    prev = s;
  }
  return out;
}

// Plain code-unit comparison, identical in Node and browsers (stable pack order).
export function cmp(a, b) { return a < b ? -1 : a > b ? 1 : 0; }
