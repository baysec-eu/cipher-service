/**
 * Input helpers for the forensic artifact ops.
 *
 * readInput: same detection rules as binUtils.toBytes (data URL, hex, base64,
 * otherwise UTF-8 text) with table-driven decoding, so a 200 MB input decodes in
 * well under a second. sniffInput: decodes only the first bytes under every
 * plausible interpretation, so an op can reject a non-matching file before the
 * whole input is decoded.
 */

const B64 = new Int16Array(256).fill(-1);
'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/'.split('').forEach((c, i) => { B64[c.charCodeAt(0)] = i; });
const HEXV = new Int8Array(256).fill(-1);
'0123456789abcdef'.split('').forEach((c, i) => { HEXV[c.charCodeAt(0)] = i; HEXV[c.toUpperCase().charCodeAt(0)] = i; });
const isWs = (c) => c === 32 || c === 9 || c === 10 || c === 13 || c === 12 || c === 11;

function utf8(s) { return new TextEncoder().encode(s); }

function decodeB64(s, start, end, limit = Infinity) {
  const out = new Uint8Array(Math.min(limit, Math.floor(((end - start) * 3) / 4) + 3));
  let o = 0, acc = 0, bits = 0;
  for (let i = start; i < end && o < out.length; i++) {
    const c = s.charCodeAt(i);
    if (c === 61) break; // '='
    const v = c < 256 ? B64[c] : -1;
    if (v < 0) continue; // whitespace
    acc = (acc << 6) | v; bits += 6;
    if (bits >= 8) { bits -= 8; out[o++] = (acc >> bits) & 0xff; }
  }
  return out.subarray(0, o);
}

function decodeHex(s, start, end, limit = Infinity) {
  const out = new Uint8Array(Math.min(limit, Math.ceil((end - start) / 2)));
  let o = 0, hi = -1;
  for (let i = start; i < end && o < out.length; i++) {
    const c = s.charCodeAt(i);
    const v = c < 256 ? HEXV[c] : -1;
    if (v < 0) continue;
    if (hi < 0) hi = v; else { out[o++] = (hi << 4) | v; hi = -1; }
  }
  return out.subarray(0, o);
}

const HAS_BUFFER = typeof globalThis.Buffer === 'function' && typeof globalThis.Buffer.from === 'function';

/** Native base64 decode of s[a:b] (whitespace allowed). */
function nativeB64(s, a, b) {
  const t = s.slice(a, b);
  if (HAS_BUFFER) { const buf = globalThis.Buffer.from(t, 'base64'); return new Uint8Array(buf.buffer, buf.byteOffset, buf.length); }
  const clean = /\s/.test(t) ? t.replace(/\s+/g, '') : t;
  const out = new Uint8Array(Math.floor(clean.length * 3 / 4));
  let o = 0;
  const STEP = 1 << 22; // multiple of 4
  for (let i = 0; i < clean.length; i += STEP) {
    const bin = atob(clean.slice(i, i + STEP));
    for (let k = 0; k < bin.length; k++) out[o++] = bin.charCodeAt(k);
  }
  return out.subarray(0, o);
}
function nativeHex(s, a, b) {
  const t = s.slice(a, b);
  const clean = /[\s:]/.test(t) ? t.replace(/[\s:]/g, '') : t;
  if (HAS_BUFFER) { const buf = globalThis.Buffer.from(clean, 'hex'); return new Uint8Array(buf.buffer, buf.byteOffset, buf.length); }
  return decodeHex(clean, 0, clean.length);
}

/**
 * Classify the input string. Same rules as toBytes, except that a string valid as both
 * hex and base64 is reported as ambiguous (kind 'hex' or 'base64' = the default choice):
 * letters-only strings (no digits) with an uppercase letter default to base64 (so
 * "AAAA..." is zero bytes, not 0xAA bytes); everything else defaults to hex.
 */
function classify(s) {
  let a = 0, b = s.length;
  while (a < b && isWs(s.charCodeAt(a))) a++;
  while (b > a && isWs(s.charCodeAt(b - 1))) b--;
  if (a === b) return { kind: 'empty' };
  if (s.startsWith('data:', a)) return { kind: 'dataurl', a, b };
  let h0 = a;
  if (s.charCodeAt(a) === 48 && (s.charCodeAt(a + 1) | 32) === 120) h0 = a + 2;
  const body = (a === 0 && b === s.length) ? s : s.slice(a, b);
  const hexBody = h0 === a ? body : body.slice(2);
  let hexOk = false, b64Ok = false;
  if (/^[0-9a-fA-F\s:]+$/.test(hexBody)) {
    const n = hexBody.length - (hexBody.match(/[\s:]/g) || []).length;
    hexOk = n >= 2 && n % 2 === 0;
  }
  if (/^[A-Za-z0-9+/\s]+={0,2}$/.test(body)) {
    const n = /\s/.test(body) ? body.replace(/\s+/g, '').length : body.length;
    b64Ok = n >= 4 && n % 4 === 0;
  }
  if (hexOk && b64Ok && h0 === a) {
    const lettersOnly = !/[0-9]/.test(body);
    const upper = /[A-F]/.test(body);
    return { kind: lettersOnly && upper ? 'base64' : 'hex', ambiguous: true, a, b, h0 };
  }
  if (hexOk) return { kind: 'hex', a: h0, b };
  if (b64Ok) return { kind: 'base64', a, b };
  return { kind: 'text', a, b };
}

/** Byte input passed directly (Uint8Array, Buffer, ArrayBuffer or a typed-array view), else null. */
function asBytes(x) {
  if (x instanceof Uint8Array) return x;
  if (x instanceof ArrayBuffer) return new Uint8Array(x);
  if (ArrayBuffer.isView(x)) return new Uint8Array(x.buffer, x.byteOffset, x.byteLength);
  return null;
}

let LAST_NOTE = '';
/** Note about how the last readInput call interpreted an ambiguous input ('' when unambiguous). */
export function inputNote() { return LAST_NOTE; }

/**
 * Decode the op input (hex, base64, data URL or text) to bytes. test(bytes) (optional) is
 * the op's signature check: for an input valid both as hex and as base64, the decoding
 * whose result passes it is used; otherwise the default choice above, and inputNote()
 * says which decoding was assumed.
 */
export function readInput(input, test = null) {
  LAST_NOTE = '';
  const direct = input != null && typeof input === 'object' ? asBytes(input) : null;
  if (direct) return direct;
  const s = input == null ? '' : String(input);
  const c = classify(s);
  if (c.kind === 'empty') return new Uint8Array(0);
  if (c.ambiguous) {
    const asHex = () => nativeHex(s, c.h0, c.b), asB64 = () => nativeB64(s, c.a, c.b);
    const order = c.kind === 'base64' ? [['base64', asB64], ['hex', asHex]] : [['hex', asHex], ['base64', asB64]];
    if (test) {
      const pass = order.filter(([, f]) => { try { return test(f().subarray(0, 1 << 20)); } catch { return false; } });
      if (pass.length === 1) return pass[0][1]();
    }
    LAST_NOTE = `read as ${order[0][0]} (the input is also valid ${order[1][0]}; letters-only text with capitals is taken as base64, anything else as hex)`;
    return order[0][1]();
  }
  if (c.kind === 'hex') return nativeHex(s, c.a, c.b);
  if (c.kind === 'base64') return nativeB64(s, c.a, c.b);
  if (c.kind === 'dataurl') {
    const comma = s.indexOf(',', c.a);
    if (comma < 0) return utf8(s.slice(c.a, c.b));
    const meta = s.slice(c.a, comma);
    if (/;base64$/i.test(meta)) return nativeB64(s, comma + 1, c.b);
    try { return utf8(decodeURIComponent(s.slice(comma + 1, c.b))); } catch { return utf8(s.slice(comma + 1, c.b)); }
  }
  return utf8(s.slice(c.a, c.b));
}

/**
 * First n bytes under each plausible interpretation (hex, base64, text, data URL),
 * without scanning the whole input. Returns an array of Uint8Array candidates.
 */
export function sniffInput(input, n = 4096) {
  const direct = input != null && typeof input === 'object' ? asBytes(input) : null;
  if (direct) return [direct.subarray(0, n)];
  const s = input == null ? '' : String(input);
  let a = 0;
  while (a < s.length && isWs(s.charCodeAt(a))) a++;
  const out = [];
  if (s.startsWith('data:', a)) {
    const comma = s.indexOf(',', a);
    if (comma > 0 && /;base64$/i.test(s.slice(a, comma))) out.push(decodeB64(s, comma + 1, Math.min(s.length, comma + 1 + n * 2), n));
    else out.push(utf8(s.slice(comma + 1, comma + 1 + n * 3)).subarray(0, n));
    return out;
  }
  const win = Math.min(s.length, a + n * 3);
  let h0 = a;
  if (s.charCodeAt(a) === 48 && (s.charCodeAt(a + 1) | 32) === 120) h0 = a + 2;
  out.push(decodeHex(s, h0, Math.min(s.length, h0 + n * 3), n));
  out.push(decodeB64(s, a, Math.min(s.length, a + Math.ceil(n * 4 / 3) + 64), n));
  out.push(utf8(s.slice(a, win)).subarray(0, n));
  return out;
}

/** True when any interpretation of the input's first bytes satisfies test(head). */
export function headMatches(input, test, n = 4096) {
  for (const h of sniffInput(input, n)) { try { if (test(h)) return true; } catch { /* ignore */ } }
  return false;
}

export const ascii = (b, o, len) => { let s = ''; for (let i = 0; i < len && o + i < b.length; i++) s += String.fromCharCode(b[o + i]); return s; };

const LONE_SURROGATE = /[\ud800-\udbff](?![\udc00-\udfff])|(?<![\ud800-\udbff])[\udc00-\udfff]/g;

/** Report size limit shared by the artifact ops (characters). */
export const REPORT_LIMITS = { chars: 128 * 1024 * 1024 }; // the run budget of the data path (128 MB of report text)

/** Accumulates report lines up to REPORT_LIMITS.chars; once full, further lines are dropped and `stopped` is set. */
export class Report {
  constructor() { this.lines = []; this.len = 0; this.stopped = false; this.note = LAST_NOTE; LAST_NOTE = ''; this.paging = ''; }
  /** Record the page shown (0-based start in the selected list, rows shown, rows selected); printed at the top of the report. */
  page(start, shown, total, param) { this.paging = pagingLine(start, shown, total, param); return this.paging; }
  push(...ls) {
    for (const l of ls) {
      if (this.stopped) return false;
      // unpaired UTF-16 surrogates cannot be written as UTF-8: shown as \uXXXX escapes instead
      const s = String(l).replace(LONE_SURROGATE, (c) => '\\u' + c.charCodeAt(0).toString(16).toUpperCase());
      if (this.len + s.length + 1 > REPORT_LIMITS.chars) { this.stopped = true; return false; }
      this.lines.push(s); this.len += s.length + 1;
    }
    return true;
  }
  /** Push every line of an array (no argument spreading, safe for very long arrays). */
  pushAll(arr) { for (const l of arr) if (!this.push(l)) return false; return true; }
  get full() { return this.stopped; }
  toString() {
    const head = [];
    if (this.note) head.push(('Input:').padEnd(22) + ' ' + this.note);
    if (this.paging) head.push(this.paging);
    if (head.length && this.lines.length >= 2 && /^=+$/.test(this.lines[1])) { const l = this.lines.slice(); l.splice(2, 0, ...head); return l.join('\n'); }
    if (this.paging) return [this.paging, ...this.lines].join('\n');
    return this.lines.join('\n');
  }
}

/** Join report lines up to REPORT_LIMITS.chars; when the limit is reached, say so. */
/**
 * The one paging notice used by every paged report: positions are 0-based like the Offset parameter
 * (Offset = records to skip). Empty when the whole selection is shown.
 */
export function pagingLine(start, shown, total, param = 'Offset') {
  start = Math.max(0, start | 0); shown = Math.max(0, shown | 0);
  if (start === 0 && shown >= total) return '';
  if (shown === 0) return `Showing no records: Offset ${start} is past the end of the ${total} selected. Set ${param} = 0 for the first page.`;
  const y = start + shown - 1;
  return `Showing records ${start}-${y} of ${total}.` + (y + 1 < total ? ` Set ${param} = ${y + 1} for the next page.` : ' This is the last page.');
}

/**
 * The warnings block shared by every artifact op: '' + 'Warnings (N):' + one line per warning, where
 * warnings that differ only in numbers are grouped (the first three listed, then "... and N more").
 */
export function warningLines(warnings, fmt = (w) => w) {
  if (!warnings || !warnings.length) return [];
  const out = ['', 'Warnings (' + warnings.length + '):'];
  const groups = new Map();
  for (const w of warnings) { const k = String(w).replace(/0x[0-9a-f]+|\d+/gi, '#'); let g = groups.get(k); if (!g) { g = { first: [], n: 0 }; groups.set(k, g); } if (g.first.length < 3) g.first.push(w); g.n++; }
  for (const g of groups.values()) {
    for (const w of g.first) out.push('  - ' + fmt(w));
    if (g.n > 3) out.push(`  - ... and ${g.n - 3} more warning(s) of the same form`);
  }
  return out;
}

export function capLines(lines, hint = '') {
  const R = new Report();
  for (const l of lines) if (!R.push(l)) break;
  return R.toString() + (R.full ? `\n\nOutput stopped: the report reached the ${(REPORT_LIMITS.chars / 1048576).toFixed(0)} MB limit.${hint ? ' ' + hint : ''}` : '');
}

/** True when the op input holds no data (empty string, whitespace only, or an empty byte array). */
export function isEmptyInput(input) {
  if (input == null) return true;
  if (typeof input === 'object') { const d = asBytes(input); if (d) return d.length === 0; }
  const s = String(input);
  for (let i = 0; i < s.length; i++) { const c = s.charCodeAt(i); if (!(c === 32 || (c >= 9 && c <= 13))) return false; }
  return true;
}
