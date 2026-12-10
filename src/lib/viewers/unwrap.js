/**
 * Wrapper removal for the structured data viewer.
 *
 * unwrap(input) -> [{ bytes, text, layers }]
 *   Every plausible interpretation of a pasted value, the original first.
 *   bytes  - Uint8Array of the interpretation
 *   text   - the same bytes as a string when they are clean UTF-8 text, else null
 *   layers - wrappers removed to get here, outermost first, e.g. ['base64', 'gzip']
 *
 * Handled: data URL, PEM armour (every block), hex (spaces, colons, 0x, \x),
 * base64, base64url, URL-encoding (percent and '+'), gzip, zlib, raw DEFLATE.
 * Layers are explored up to 6 deep; duplicates (same bytes) are dropped.
 * Never throws.
 */

import { base64ToBytes, hexToBytes } from '../binary/binUtils.js';
import { allPemBlocks, utf8Strict, inflateLimited, budgetOf } from './common.js';
import { trimEndSet } from '../util/trimEnd.js';

const TE = new TextEncoder();
const MAX_RESULTS = 40;

function cleanText(bytes) {
  if (!bytes.length) return '';
  // cheap byte pre-scan: any C0 control other than tab/CR/LF means binary
  for (let i = 0, n = Math.min(bytes.length, 65536); i < n; i++) {
    const b = bytes[i];
    if (b < 0x20 && b !== 9 && b !== 10 && b !== 13) return null;
  }
  const s = utf8Strict(bytes);
  if (s == null) return null;
  // reject binary-looking strings (control characters other than whitespace)
  let bad = 0;
  for (let i = 0; i < s.length && i < 65536; i++) {
    const c = s.charCodeAt(i);
    if ((c < 0x20 && c !== 9 && c !== 10 && c !== 13) || c === 0x7f) bad++;
  }
  return bad === 0 ? s : null;
}

function sameBytes(a, b) {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
  return true;
}

function decodeTextLayers(s) {
  // returns [{ bytes, layer }]
  const out = [];
  const t = s.trim();
  if (!t) return out;
  const dm = t.match(/^data:([^,]*?)(;base64)?,(.*)$/s);
  if (dm) {
    try { out.push({ bytes: dm[2] ? base64ToBytes(dm[3]) : TE.encode(decodeURIComponent(dm[3])), layer: 'data URL' + (dm[1] ? ' (' + dm[1] + ')' : '') }); } catch { /* ignore */ }
    return out;
  }
  if (t.includes('-----BEGIN ')) {
    const blocks = allPemBlocks(t);
    const good = blocks.filter((b) => b.bytes && b.bytes.length);
    // several blocks: also offer their DER bytes back to back, so bundle viewers can give
    // byte ranges into one buffer (each block starts where the previous one ends)
    if (good.length > 1) {
      const total = good.reduce((a, b) => a + b.bytes.length, 0);
      const cat = new Uint8Array(total);
      let o = 0;
      for (const b of good) { cat.set(b.bytes, o); o += b.bytes.length; }
      out.push({ bytes: cat, layer: 'PEM bundle (' + good.length + ' blocks, DER concatenated)' });
    }
    blocks.forEach((b, i) => { if (b.bytes && b.bytes.length) out.push({ bytes: b.bytes, layer: 'PEM ' + b.label + (blocks.length > 1 ? ' #' + (i + 1) : '') }); });
    if (blocks.length) return out;
  }
  // a JavaScript "binary string" (one char per byte, e.g. a file read as latin1)
  if (/[\x80-\xff]/.test(t) && !/[^\x00-\xff]/.test(s)) {
    const b = new Uint8Array(s.length);
    for (let i = 0; i < s.length; i++) b[i] = s.charCodeAt(i);
    out.push({ bytes: b, layer: 'binary string (latin1)' });
  }
  const head = t.slice(0, 4096);
  const hexish = /^[\s0-9a-fA-Fx:,\\-]*$/.test(head);
  const b64ish = /^[A-Za-z0-9+/=_\-\s]*$/.test(head);
  const pctish = head.includes('%') || t.length < 4096;
  // hex
  const hx = !hexish ? '' : t.replace(/\\x/gi, '').replace(/^0x/i, '').replace(/[\s:,-]/g, '');
  if (hx.length >= 4 && hx.length % 2 === 0 && /^[0-9a-fA-F]+$/.test(hx) && !/^\d{1,12}$/.test(hx)) {
    out.push({ bytes: hexToBytes(hx), layer: 'hex' });
  }
  // URL encoding
  if (pctish && /%[0-9a-fA-F]{2}/.test(t)) {
    try { out.push({ bytes: TE.encode(decodeURIComponent(t.replace(/\+/g, ' '))), layer: 'URL-encoding', urlText: true }); } catch { /* ignore */ }
    try { const d = decodeURIComponent(t); if (d !== t.replace(/\+/g, ' ')) out.push({ bytes: TE.encode(d), layer: 'URL-encoding (+ kept)', urlText: true }); } catch { /* ignore */ }
  }
  // base64 / base64url
  const c = b64ish ? t.replace(/\s+/g, '') : '';
  if (c.length >= 8 && !/^[0-9a-fA-F]+$/.test(c)) {
    if (/^[A-Za-z0-9+/]+={0,2}$/.test(c) && trimEndSet(c, '=').length % 4 !== 1) {
      try { const p = trimEndSet(c, '='); out.push({ bytes: base64ToBytes(p + '='.repeat((4 - p.length % 4) % 4)), layer: 'base64' }); } catch { /* ignore */ }
    } else if (/^[A-Za-z0-9_-]+={0,2}$/.test(c) && trimEndSet(c, '=').length % 4 !== 1) {
      try {
        const p = trimEndSet(c, '=').replace(/-/g, '+').replace(/_/g, '/');
        out.push({ bytes: base64ToBytes(p + '='.repeat((4 - p.length % 4) % 4)), layer: 'base64url' });
      } catch { /* ignore */ }
    }
  }
  return out;
}

function decodeByteLayers(b, budget) {
  const out = [];
  if (b.length < 3) return out;
  const gz = b[0] === 0x1f && b[1] === 0x8b;
  const zl = !gz && (b[0] & 0x0f) === 8 && (((b[0] << 8) | b[1]) % 31) === 0;
  if (gz || zl) {
    const r = inflateLimited(b, gz ? 'gzip' : 'zlib', budget, gz ? 'gzip' : 'zlib');
    if (r.bytes.length && (!r.error || r.limited)) out.push({ bytes: r.bytes, layer: (gz ? 'gzip' : 'zlib') + (r.limited ? ' (stopped at limit)' : ''), limited: r.limited });
    else if (r.bytes.length) out.push({ bytes: r.bytes, layer: (gz ? 'gzip' : 'zlib') + ' (truncated stream)' });
  } else if (b.length <= (16 << 20)) {
    // raw DEFLATE: only accept when it decodes cleanly and expands to something text-like or larger
    const r = inflateLimited(b, 'deflate', budget, 'deflate');
    if (!r.error && r.bytes.length > 0 && (r.limited || r.bytes.length >= b.length || cleanText(r.bytes) != null)) out.push({ bytes: r.bytes, layer: 'deflate' + (r.limited ? ' (stopped at limit)' : ''), limited: r.limited });
    else if (r.limited) out.push({ bytes: r.bytes, layer: 'deflate (stopped at limit)', limited: true });
  }
  return out;
}

/**
 * unwrap(input, budgetOrOpts?) -> candidates. A budget (see common.js makeBudget)
 * caps decompression and the number of layers; when a limit stops unwrapping, an
 * event is recorded on the budget (kind 'decompression' or 'layers') and the
 * candidate carries `limited: true`.
 */
export function unwrap(input, budgetOrOpts) {
  const budget = budgetOf(budgetOrOpts);
  const maxDepth = budget.limits.maxLayers;
  const results = [];
  let first;
  if (input instanceof Uint8Array) first = { bytes: input, text: cleanText(input), layers: [] };
  else {
    const s = input == null ? '' : String(input);
    first = { bytes: TE.encode(s), text: s, layers: [] };
  }
  results.push(first);
  const queue = [first];
  let layerStop = null;
  while (queue.length && results.length < MAX_RESULTS) {
    const cur = queue.shift();
    if (cur.limited) continue; // do not decode further inside a capped layer
    if (cur.layers.length >= maxDepth) {
      const more = (cur.text != null && decodeTextLayers(cur.text).length) || decodeByteLayers(cur.bytes.subarray(0, 4096), { limits: budget.limits, events: [], inflated: 0 }).length;
      if (more && !layerStop) layerStop = cur;
      continue;
    }
    const next = [];
    if (cur.text != null) for (const d of decodeTextLayers(cur.text)) next.push(d);
    for (const d of decodeByteLayers(cur.bytes, budget)) next.push(d);
    for (const d of next) {
      if (!d.bytes || !d.bytes.length) continue;
      if (results.some((r) => sameBytes(r.bytes, d.bytes))) continue;
      const item = { bytes: d.bytes, text: cleanText(d.bytes), layers: cur.layers.concat(d.layer) };
      if (d.limited) item.limited = true;
      results.push(item);
      queue.push(item);
      if (results.length >= MAX_RESULTS) break;
    }
  }
  if (layerStop) {
    layerStop.layerLimit = true;
    budget.events.push({ kind: 'layers', message: 'wrapper layer limit reached (' + maxDepth + ' layers): ' + layerStop.layers.join(' -> ') + ' -> more', layer: '' });
  }
  return results;
}
