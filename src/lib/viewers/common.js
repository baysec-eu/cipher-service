/**
 * Shared helpers for the structured data viewer pack (src/lib/viewers/).
 *
 * Everything is pure JS, runs in the browser and in Node, never throws on bad
 * input, and makes no network calls.
 *
 * API
 *   readInput(input, opts)   -> { bytes, layers, warnings, pem }  text input -> bytes
 *                               accepts hex (spaces/colons/0x ok), base64, base64url,
 *                               data: URLs, URL-encoded base64, PEM (first block, all
 *                               blocks in `pem`), raw text; opts.unwrap (default true)
 *                               also strips gzip / zlib / raw-deflate layers.
 *   allPemBlocks(text)       -> [{ label, headers, bytes }]
 *   b64urlToBytes(s) / bytesToB64url(b)
 *   inflateAny(bytes)        -> { bytes, kind } | null   (gzip, zlib, raw deflate)
 *   Report                   -> report builder (title / section / kv / line / warn)
 *   esc(str)                 -> printable, quoted-safe representation
 *   latin1(bytes) / utf8(bytes) / isMostlyText(bytes)
 *   hexdump(bytes, base)     -> array of lines "00000000  xx xx ...  |ascii|"
 *   fmtError(what, expected) -> "Error: ..." string
 *   toHex / fromHex / toB64 / fromB64 re-exported from binUtils
 *   encodeOut(bytes, fmt)    -> string in 'hex' | 'base64' | 'text' | 'dataurl'
 *   OUTPUT_OPTIONS           -> select options for an output-format parameter
 */

import { Gunzip, Unzlib, Inflate } from 'fflate';
import { bytesToHex, hexToBytes, bytesToBase64, base64ToBytes } from '../binary/binUtils.js';
import { trimEndSet } from '../util/trimEnd.js';

export { bytesToHex as toHex, hexToBytes as fromHex, bytesToBase64 as toB64, base64ToBytes as fromB64 };

const TE = new TextEncoder();

export function utf8Bytes(s) { return TE.encode(String(s)); }

export function latin1(bytes, start = 0, end = bytes.length) {
  let s = '';
  for (let i = start; i < end; i += 0x4000) s += String.fromCharCode.apply(null, bytes.subarray(i, Math.min(end, i + 0x4000)));
  return s;
}

export function utf8(bytes) {
  try { return new TextDecoder('utf-8', { fatal: false }).decode(bytes); } catch { return latin1(bytes); }
}

export function utf8Strict(bytes) {
  try { return new TextDecoder('utf-8', { fatal: true }).decode(bytes); } catch { return null; }
}

/** True when >= 90 % of bytes are printable ASCII / whitespace (or valid UTF-8 text). */
export function isMostlyText(bytes) {
  if (!bytes || !bytes.length) return false;
  let p = 0;
  for (let i = 0; i < bytes.length; i++) {
    const b = bytes[i];
    if ((b >= 0x20 && b < 0x7f) || b === 9 || b === 10 || b === 13) p++;
  }
  if (p / bytes.length >= 0.9) return true;
  const s = utf8Strict(bytes);
  return s != null && !/[\u0000-\u0008\u000e-\u001f]/.test(s);
}

/** Printable escaped form of a JS string (control chars as \xNN, keeps Unicode). */
export function esc(str) {
  return String(str).replace(/[\u0000-\u001f\u007f-\u009f\\"]/g, (c) => {
    if (c === '\\') return '\\\\';
    if (c === '"') return '\\"';
    if (c === '\n') return '\\n';
    if (c === '\r') return '\\r';
    if (c === '\t') return '\\t';
    return '\\x' + c.charCodeAt(0).toString(16).padStart(2, '0');
  });
}

export function b64urlToBytes(s) {
  const t = trimEndSet(String(s).replace(/\s+/g, '').replace(/-/g, '+').replace(/_/g, '/'), '=');
  if (!/^[A-Za-z0-9+/]*$/.test(t)) return null;
  if (t.length % 4 === 1) return null;
  try { return base64ToBytes(t + '='.repeat((4 - (t.length % 4)) % 4)); } catch { return null; }
}

export function bytesToB64url(b) {
  return bytesToBase64(b).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

export function allPemBlocks(text) {
  const out = [];
  const re = /-----BEGIN ([A-Z0-9 #._-]+)-----([\s\S]*?)-----END \1-----/g;
  let m;
  while ((m = re.exec(String(text)))) {
    const body = m[2];
    const headers = {};
    let b64 = body;
    if (/^\s*[A-Za-z-]+:/m.test(body)) {
      const parts = body.split(/\r?\n\s*\r?\n/);
      if (parts.length > 1) {
        for (const line of parts[0].split(/\r?\n/)) {
          const i = line.indexOf(':');
          if (i > 0) headers[line.slice(0, i).trim()] = line.slice(i + 1).trim();
        }
        b64 = parts.slice(1).join('\n');
      }
    }
    // OpenPGP armor carries a CRC24 line "=XXXX"; strip it here (callers that care parse it themselves).
    b64 = b64.replace(/^=[A-Za-z0-9+/]{4}\s*$/m, '');
    let bytes = null;
    try { bytes = base64ToBytes(b64.replace(/[^A-Za-z0-9+/=]/g, '')); } catch { bytes = null; }
    out.push({ label: m[1], headers, bytes, start: m.index, end: re.lastIndex });
  }
  return out;
}

/** Strip gzip / zlib / raw deflate (capped, see inflateLimited). Returns null when none applies. */
export function inflateAny(bytes, budget) {
  if (!bytes || bytes.length < 3) return null;
  let kind = null;
  if (bytes[0] === 0x1f && bytes[1] === 0x8b) kind = 'gzip';
  else if ((bytes[0] & 0x0f) === 8 && ((bytes[0] << 8) | bytes[1]) % 31 === 0) kind = 'zlib';
  if (!kind) return null;
  const r = inflateLimited(bytes, kind, budget, kind);
  if (r.error && !r.bytes.length) return null;
  return { bytes: r.bytes, kind, limited: r.limited };
}

/** Raw DEFLATE (no header), used by SAML redirect binding and similar. Capped. */
export function inflateRaw(bytes, budget) {
  const r = inflateLimited(bytes, 'deflate', budget, 'deflate');
  if (r.error && !r.bytes.length) return null;
  return r.bytes;
}

const HEX_RE = /^(?:0x)?[0-9a-fA-F]+$/;

/**
 * Turn the catalogue's text input into bytes.
 * opts.unwrap (default true): strip gzip/zlib layers.
 * opts.text (default false): when the input is not hex/base64, keep its UTF-8 bytes
 *   (otherwise also UTF-8 bytes, but a layer 'text' is recorded so callers can decide).
 * opts.preferText: skip the hex/base64 interpretation when the text already looks
 *   like the target textual format (callers pass a predicate).
 */
export function readInput(input, opts = {}) {
  const unwrap = opts.unwrap !== false;
  const layers = [];
  const warnings = [];
  let pem = [];
  let s = input == null ? '' : (input instanceof Uint8Array ? null : String(input));
  let bytes;
  if (s === null) { bytes = input; layers.push('bytes'); }
  else {
    s = s.trim();
    if (opts.preferText && opts.preferText(s)) {
      return { bytes: utf8Bytes(s), layers: ['text'], warnings, pem, text: s };
    }
    const dm = s.match(/^data:[^,]*?(;base64)?,(.*)$/s);
    if (s.includes('-----BEGIN ')) {
      pem = allPemBlocks(s);
      if (pem.length && pem[0].bytes) { bytes = pem[0].bytes; layers.push('PEM ' + pem[0].label); }
    }
    if (!bytes && dm) {
      try { bytes = dm[1] ? base64ToBytes(dm[2]) : utf8Bytes(decodeURIComponent(dm[2])); layers.push('data URL'); } catch { /* fall through */ }
    }
    if (!bytes) {
      const hexC = s.replace(/[\s:]/g, '').replace(/^0x/i, '').replace(/\\x/g, '');
      if (hexC.length >= 2 && hexC.length % 2 === 0 && HEX_RE.test(hexC) && !/^\d+$/.test(hexC.slice(0, 64)) ) { bytes = hexToBytes(hexC); layers.push('hex'); }
      else if (hexC.length >= 2 && hexC.length % 2 === 0 && /^[0-9a-fA-F]+$/.test(hexC) && hexC.length > 8) { bytes = hexToBytes(hexC); layers.push('hex'); }
    }
    if (!bytes) {
      let t = s;
      if (/%[0-9a-fA-F]{2}/.test(t) && /^[A-Za-z0-9%._~+/=-]+$/.test(t)) { try { t = decodeURIComponent(t); layers.push('URL-decoded'); } catch { /* keep */ } }
      const c = t.replace(/\s+/g, '');
      if (c.length >= 4 && /^[A-Za-z0-9+/]+={0,2}$/.test(c) && (c.length % 4 === 0 || !/[+/]/.test(c) || true)) {
        const b = c.length % 4 === 1 ? null : b64urlToBytes(c);
        if (b && b.length) { bytes = b; layers.push('base64'); }
      } else if (c.length >= 4 && /^[A-Za-z0-9_-]+={0,2}$/.test(c)) {
        const b = b64urlToBytes(c);
        if (b && b.length) { bytes = b; layers.push('base64url'); }
      }
    }
    if (!bytes) { bytes = utf8Bytes(s); layers.push('text'); }
  }
  if (unwrap) {
    for (let i = 0; i < 4; i++) {
      const r = inflateAny(bytes, opts.budget);
      if (!r) break;
      bytes = r.bytes; layers.push(r.kind);
      // a base64 / hex body inside the compressed layer is common for tokens
    }
  }
  return { bytes, layers, warnings, pem };
}

export function fmtError(found, expected) {
  return 'Error: ' + found + (expected ? '; expected ' + expected : '') + '.';
}

export function hexdump(bytes, base = 0, start = 0, end = bytes.length) {
  const lines = [];
  for (let off = start; off < end; off += 16) {
    let h = '';
    let a = '';
    for (let i = 0; i < 16; i++) {
      if (off + i < end) {
        const b = bytes[off + i];
        h += b.toString(16).padStart(2, '0') + ' ';
        a += b >= 0x20 && b < 0x7f ? String.fromCharCode(b) : '.';
      } else h += '   ';
      if (i === 7) h += ' ';
    }
    lines.push((base + off - start).toString(16).padStart(8, '0') + '  ' + h + ' |' + a + '|');
  }
  return lines;
}

/** Report builder matching the house style: title, '=' rule, sections with '-' rules. */
export class Report {
  constructor(title) { this.L = [title, '='.repeat(60)]; this.warnings = []; }
  line(s = '') { this.L.push(s); return this; }
  lines(arr, indent = '') { for (const s of arr) this.L.push(indent + s); return this; }
  section(title) { this.L.push(''); this.L.push(title); this.L.push('-'.repeat(60)); return this; }
  kv(k, v, width = 24) { if (v === undefined || v === null || v === '') return this; this.L.push((k + ':').padEnd(width) + ' ' + v); return this; }
  warn(w) { this.warnings.push(w); return this; }
  toString() {
    const out = this.L.slice();
    if (this.warnings.length) {
      out.push('');
      out.push('Warnings');
      out.push('-'.repeat(60));
      for (const w of this.warnings) out.push('  ' + w);
    }
    return out.join('\n');
  }
}

/** Wrap a report function so an unexpected exception becomes an "Error:" string. */
export function safe(fn) {
  return function (...args) {
    try {
      const r = fn.apply(this, args);
      if (r && typeof r.then === 'function') return r.catch((e) => 'Error: unexpected failure (' + (e && e.message ? e.message : e) + ').');
      return r;
    } catch (e) {
      return 'Error: unexpected failure (' + (e && e.message ? e.message : e) + ').';
    }
  };
}

export const OUTPUT_OPTIONS = [
  { value: 'hex', label: 'Hex' },
  { value: 'base64', label: 'Base64' },
  { value: 'text', label: 'Text (UTF-8)' },
  { value: 'dataurl', label: 'Data URL' },
];

export function encodeOut(bytes, fmt = 'hex', mime = 'application/octet-stream') {
  switch (fmt) {
    case 'base64': return bytesToBase64(bytes);
    case 'text': return utf8(bytes);
    case 'dataurl': return 'data:' + mime + ';base64,' + bytesToBase64(bytes);
    default: return bytesToHex(bytes);
  }
}

/** Unix seconds (number or BigInt) -> ISO string, or '' when out of range. */
export function isoFromUnix(sec) {
  const n = Number(sec);
  if (!isFinite(n) || Math.abs(n) > 8.64e12) return '';
  try { const iso = new Date(n * 1000).toISOString(); return iso.endsWith('.000Z') ? iso.slice(0, -5) + 'Z' : iso; } catch { return ''; }
}

/** Windows FILETIME (100 ns since 1601) given as BigInt -> ISO string. */
export function isoFromFiletime(ft) {
  try {
    const ms = Number(BigInt(ft) / 10000n) - 11644473600000;
    if (!isFinite(ms) || Math.abs(ms) > 8.64e15) return '';
    return new Date(ms).toISOString();
  } catch { return ''; }
}

// ---------------------------------------------------------------------------
// Resource budget (decompression bombs, node counts, detection time)
// ---------------------------------------------------------------------------
// One budget object travels through unwrap and every decoder of one detect / parse
// call (opts.budget). All inflation goes through inflateLimited(), which streams and
// stops at the cap. When a cap triggers, budget.events gets an entry and the
// registry / viewerOp turn it into a HIGH finding "possible decompression bomb".

const MB = 1024 * 1024;
export const DEFAULT_LIMITS = Object.freeze({
  maxLayerBytes: 64 * MB,   // inflated bytes per decompression layer
  maxTotalBytes: 256 * MB,  // inflated bytes across all layers of one call
  maxRatio: 1000,           // output:input ratio, enforced once output exceeds ratioFloor
  ratioFloor: 8 * MB,
  maxNodes: 2000000,        // tree nodes a decoder may build
  maxDepth: 512,            // nesting depth for recursive formats
  maxDetectMs: 4000,        // wall time for detectAll across all viewers
  maxLayers: 16,            // wrapper layers unwrap explores
});

export function makeBudget(limits) {
  const l = Object.assign({}, DEFAULT_LIMITS, limits || {});
  // raised size limits get proportionally more detection time unless a time is given
  if (limits && limits.maxDetectMs === undefined) {
    const scale = Math.max(1, l.maxTotalBytes / DEFAULT_LIMITS.maxTotalBytes, l.maxLayerBytes / DEFAULT_LIMITS.maxLayerBytes, l.maxRatio / DEFAULT_LIMITS.maxRatio > 1 ? Math.min(8, Math.log10(l.maxRatio / DEFAULT_LIMITS.maxRatio) + 2) : 1);
    l.maxDetectMs = Math.round(DEFAULT_LIMITS.maxDetectMs * Math.min(scale, 30));
  }
  return {
    limits: l,
    inflated: 0,
    nodes: 0,
    started: Date.now(),
    events: [],
    /** Count tree nodes; returns false once maxNodes is exceeded (records one event). */
    node(n = 1) {
      this.nodes += n;
      if (this.nodes > l.maxNodes) {
        if (!this.events.some((e) => e.kind === 'nodes')) this.events.push({ kind: 'nodes', message: 'node limit reached (' + l.maxNodes + ' nodes)' });
        return false;
      }
      return true;
    },
    elapsed() { return Date.now() - this.started; },
  };
}

/** Accept an opts object, a budget, or nothing; always return a budget. */
export function budgetOf(x) {
  if (x && x.limits && Array.isArray(x.events)) return x;
  if (x && x.budget && x.budget.limits) return x.budget;
  const b = makeBudget(x && x.limits);
  if (x && typeof x === 'object' && !Object.isFrozen(x)) { try { x.budget = b; } catch { /* ignore */ } }
  return b;
}

function mbs(n) { return (n / MB).toFixed(n < 10 * MB ? 1 : 0) + ' MB'; }

/**
 * Streaming inflate with caps.
 * kind: 'gzip' | 'zlib' | 'deflate' | 'auto' (gzip/zlib by magic, else raw deflate)
 * Returns { bytes, kind, limited, error } - bytes holds what was decoded so far
 * (also on error or when limited); never throws.
 */
export function inflateLimited(input, kind, budgetOrOpts, label) {
  const budget = budgetOf(budgetOrOpts);
  const l = budget.limits;
  let k = kind;
  if (k === 'auto') {
    if (input[0] === 0x1f && input[1] === 0x8b) k = 'gzip';
    else if (input.length > 1 && (input[0] & 0x0f) === 8 && (((input[0] << 8) | input[1]) % 31) === 0) k = 'zlib';
    else k = 'deflate';
  }
  const chunks = [];
  let total = 0;
  let limited = false;
  let error = null;
  let done = false;
  const remainingTotal = Math.max(0, l.maxTotalBytes - budget.inflated);
  const cap = Math.min(l.maxLayerBytes, remainingTotal);
  const onData = (chunk, final) => {
    if (limited) return;
    if (total + chunk.length > cap) {
      chunks.push(chunk.subarray(0, Math.max(0, cap - total)));
      total = cap;
      limited = true;
      return;
    }
    chunks.push(chunk);
    total += chunk.length;
    if (final) done = true;
  };
  let stream;
  try {
    stream = k === 'gzip' ? new Gunzip(onData) : k === 'zlib' ? new Unzlib(onData) : new Inflate(onData);
  } catch (e) { return { bytes: new Uint8Array(0), kind: k, limited: false, error: String(e && e.message || e) }; }
  const STEP = 1024; // small input steps bound the output burst per push to about 1 MB
  let consumed = 0;
  try {
    for (let p = 0; p < input.length && !limited; p += STEP) {
      const end = Math.min(input.length, p + STEP);
      stream.push(input.subarray(p, end), end === input.length);
      consumed = end;
      if (total > l.ratioFloor && total / Math.max(1, consumed) > l.maxRatio) { limited = true; break; }
    }
  } catch (e) {
    error = String(e && e.message || e);
  }
  const out = new Uint8Array(total);
  let o = 0;
  for (const c of chunks) { out.set(c, o); o += c.length; }
  budget.inflated += total;
  if (limited) {
    const ratio = Math.round(total / Math.max(1, consumed));
    budget.events.push({
      kind: 'decompression',
      message: 'decompression limit reached (' + mbs(total) + ', ratio ' + ratio + ':1)',
      layer: label || k,
      bytes: total,
      ratio,
    });
  }
  if (!error && !done && !limited && consumed === input.length && total === 0) error = 'no output';
  return { bytes: out, kind: k, limited, error };
}

/** Turn budget events into findings / warnings on a result (idempotent). */
export function applyBudget(res, budget, layers) {
  if (!res || !budget || !budget.events.length) return res;
  res.findings = res.findings || [];
  res.warnings = res.warnings || [];
  for (const e of budget.events) {
    if (e.reported && e.reported.includes(res)) continue;
    (e.reported = e.reported || []).push(res);
    const chain = (layers && layers.length ? layers.join(' -> ') + ' -> ' : '') + (e.layer || '');
    if (e.kind === 'decompression') {
      res.findings.unshift({ severity: 'high', title: 'possible decompression bomb', detail: e.message + (chain ? ' at ' + chain : '') + '; showing what was decoded up to that limit.' });
    } else {
      res.findings.unshift({ severity: 'medium', title: 'resource limit reached', detail: e.message + '; the output is partial (shown up to that limit).' });
    }
    res.warnings.push(e.message + (chain ? ' (' + chain + ')' : ''));
    res.limitHit = true;
  }
  return res;
}
