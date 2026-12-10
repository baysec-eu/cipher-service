/**
 * Registry of structured data viewers.
 *
 * allViewers()               -> Promise<[viewer]>   every VIEWERS entry of every module
 * detectAll(input, opts)     -> Promise<[{ viewer, confidence, layers, candidate, checked?, parsed?, result? }]>
 *                               ranked best first; one row per viewer (its best unwrap
 *                               candidate); confidence 0 rows are omitted. For inputs up
 *                               to 2 MB the top rows are parse-checked: rows whose parse
 *                               fails (ok false or empty tree) rank below every row that
 *                               parses, and `result` holds the parsed Result for reuse.
 *                               opts.sanity = false skips the check.
 * parseWith(id, input, opts) -> Promise<Result & { layers }>
 *                               opts.layers (array) forces a specific unwrap candidate
 * listViewers()              -> Promise<[{ id, label, group }]>  for the format picker
 *
 * Modules are imported lazily; a module that fails to load is skipped (its
 * formats are simply not offered) and reported by loadErrors().
 */

import { unwrap } from './unwrap.js';
import { result as emptyResult } from './tree.js';
import { makeBudget, applyBudget, DEFAULT_LIMITS } from './common.js';

export { DEFAULT_LIMITS };

// One loader per decoder module. Add a line when a module lands.
const LOADERS = [
  ['textFormats', () => import('./textFormats.js')],
  ['jwtViewer', () => import('./jwtViewer.js')],
  ['jose', () => import('./jose.js')],
  ['saml', () => import('./saml.js')],
  ['tokens', () => import('./tokens.js')],
  ['javaSer', () => import('./javaSer.js')],
  ['pickle', () => import('./pickle.js')],
  ['phpSer', () => import('./phpSer.js')],
  ['rubyMarshal', () => import('./rubyMarshal.js')],
  ['nrbf', () => import('./nrbf.js')],
  ['ntlm', () => import('./ntlm.js')],
  ['kerberos', () => import('./kerberos.js')],
  ['pki', () => import('./pki.js')],
  ['asn1View', () => import('./asn1View.js')],
  ['ssh', () => import('./ssh.js')],
  ['pgpPackets', () => import('./pgpPackets.js')],
  ['signFiles', () => import('./signFiles.js')],
  ['cborMsgpack', () => import('./cborMsgpack.js')],
  ['bsonAvroBencode', () => import('./bsonAvroBencode.js')],
  ['bplist', () => import('./bplist.js')],
  ['protoThrift', () => import('./protoThrift.js')],
];

let cache = null;
const errors = [];

export async function allViewers() {
  if (cache) return cache;
  const list = [];
  const seen = new Set();
  for (const [name, load] of LOADERS) {
    try {
      const mod = await load();
      for (const v of mod.VIEWERS || []) {
        if (!v || !v.id || seen.has(v.id) || typeof v.detect !== 'function' || typeof v.parse !== 'function') continue;
        seen.add(v.id);
        list.push(v);
      }
    } catch (e) {
      errors.push(name + ': ' + (e && e.message ? e.message : String(e)));
    }
  }
  cache = list;
  return list;
}

export function loadErrors() {
  return errors.slice();
}

export async function listViewers() {
  return (await allViewers()).map((v) => ({ id: v.id, label: v.label, group: v.group }));
}

// Each wrapper layer costs a little confidence so the shallowest reading wins ties.
const LAYER_PENALTY = 0.02;

// Binary formats never claim the pasted text itself: they only score on bytes that
// came out of a wrapper (base64, hex, PEM, gzip, ...) or on input that is not clean text.
// Formats that are legitimately printable (pickle protocol 0, PHP serialize, bencode,
// armored PGP, PEM bundles, tokens, SSH lines) are not in this set.
export const BINARY_VIEWERS = new Set([
  'java-serialization', 'ruby-marshal', 'nrbf', 'kerberos', 'kerberos-ccache', 'keytab', 'spnego',
  'asn1', 'snmp', 'x509', 'pkcs7', 'csr', 'crl', 'ocsp-request', 'ocsp-response', 'pkcs12',
  'cbor', 'msgpack', 'bson', 'bplist', 'avro', 'thrift', 'protobuf',
]);

function candidateScore(v, c) {
  if (BINARY_VIEWERS.has(v.id) && c.layers.length === 0 && c.text != null) return 0;
  let conf = 0;
  try { conf = Number(v.detect(c.bytes, c.text)) || 0; } catch { conf = 0; }
  return conf;
}

function treeEmpty(r) {
  if (!r || !r.tree) return true;
  return !(r.tree.value !== undefined || (r.tree.children && r.tree.children.length));
}

/**
 * A parse counts as a successful recognition only when the decoder says ok, the tree
 * is not empty, no top-level node is an error / trailing-data node, and (for
 * schema-less guesses) the decoder's own plausibility score is high enough.
 * Decoders may set res.plausibility (0..1) and res.trailing (bytes left unparsed).
 */
export function parseSucceeded(res) {
  if (!res || !res.ok || treeEmpty(res)) return false;
  if (typeof res.plausibility === 'number' && res.plausibility < 0.5) return false;
  if (res.trailing > 0) return false;
  const top = res.tree.type === 'root' ? res.tree.children || [] : [res.tree];
  if (top.some((n) => n.type === 'error' || n.type === 'trailing' || n.key === 'trailing data' || n.key === 'error')) return false;
  return true;
}

/** Rows at or above this confidence (and parsed) may be opened automatically. */
export const AUTO_OPEN_THRESHOLD = 0.6;

// Parse-check the best rows so a format that sniffs well but does not parse is
// demoted below every format that does. Skipped above this input size (detection
// stays sniff-only and rows carry checked: false).
const SANITY_MAX_BYTES = 2 * 1024 * 1024;
const SANITY_ROWS = 6;

/**
 * detectAll(input, opts) -> rows (array) with extra properties:
 *   rows.budget  the resource budget used (limits, events)
 *   rows.notes   human-readable notes (limits reached, layer chain, time limit)
 * Each row: { viewer, confidence, layers, candidate, checked, parsed, result,
 *             recognised (parsed and confidence >= AUTO_OPEN_THRESHOLD) }
 * opts.limits overrides DEFAULT_LIMITS; opts.sanity = false skips parse checks.
 */
export async function detectAll(input, opts = {}) {
  const viewers = await allViewers();
  const budget = makeBudget(opts.limits);
  const cands = unwrap(input, budget);
  const rows = [];
  const notes = [];
  let timedOut = false;
  for (const v of viewers) {
    if (budget.elapsed() >= budget.limits.maxDetectMs) { timedOut = true; break; }
    let best = null;
    for (const c of cands) {
      if (budget.elapsed() >= budget.limits.maxDetectMs) { timedOut = true; break; }
      const conf = candidateScore(v, c);
      if (conf <= 0) continue;
      const score = Math.max(0, Math.min(1, conf) - LAYER_PENALTY * c.layers.length);
      if (!best || score > best.confidence) best = { viewer: v, confidence: score, layers: c.layers, candidate: c };
    }
    if (best && best.confidence > 0) rows.push(best);
  }
  rows.sort((a, b) => b.confidence - a.confidence || a.layers.length - b.layers.length);
  const size = cands[0] ? cands[0].bytes.length : 0;
  if (opts.sanity !== false && size <= SANITY_MAX_BYTES) {
    for (const r of rows.slice(0, SANITY_ROWS)) {
      if (budget.elapsed() >= budget.limits.maxDetectMs) { timedOut = true; break; }
      let res = null;
      try { res = await r.viewer.parse(r.candidate.bytes, r.candidate.text, { budget }); } catch { res = null; }
      r.checked = true;
      r.parsed = parseSucceeded(res);
      if (res) { res.layers = r.candidate.layers; res.viewer = r.viewer.id; applyBudget(res, budget, r.candidate.layers); r.result = res; }
    }
    rows.sort((a, b) => (b.parsed === false ? 0 : 1) - (a.parsed === false ? 0 : 1) || b.confidence - a.confidence || a.layers.length - b.layers.length);
  }
  for (const r of rows) r.recognised = r.parsed !== false && r.confidence >= AUTO_OPEN_THRESHOLD;
  for (const e of budget.events) notes.push(e.message + (e.layer ? ' (' + e.layer + ')' : ''));
  if (timedOut) {
    const sizeHit = budget.events.some((e) => e.kind === 'decompression');
    notes.push('detection stopped by the TIME limit (' + budget.limits.maxDetectMs + ' ms, ' + (sizeHit ? 'a size limit was also reached' : 'no size limit was reached') + '); not every format was tried. Raise limits.maxDetectMs to continue.');
    rows.timedOut = true;
  }
  const deepest = cands.reduce((a, c) => (c.layers.length > a.layers.length ? c : a), cands[0] || { layers: [] });
  if (deepest.layers.length) notes.push('wrappers removed: ' + deepest.layers.join(' -> '));
  rows.budget = budget;
  rows.notes = notes;
  return rows;
}

export async function parseWith(id, input, opts = {}) {
  const viewers = await allViewers();
  const v = viewers.find((x) => x.id === id);
  if (!v) {
    const r = emptyResult('Unknown format');
    r.warnings.push('No viewer with id "' + id + '" is available.');
    return r;
  }
  const budget = opts.budget && opts.budget.limits ? opts.budget : makeBudget(opts.limits);
  opts = Object.assign({}, opts, { budget });
  const cands = unwrap(input, budget);
  let cand = null;
  if (Array.isArray(opts.layers)) cand = cands.find((c) => c.layers.join('|') === opts.layers.join('|')) || null;
  if (!cand) {
    let bestC = -1;
    for (const c of cands) {
      const conf = candidateScore(v, c) - LAYER_PENALTY * c.layers.length;
      if (conf > bestC) { bestC = conf; cand = c; }
    }
    // nothing recognisable: parse the shallowest binary reading (or the raw text)
    if (bestC <= 0) cand = cands.find((c) => c.layers.length && c.text == null) || cands[0];
  }
  let res;
  try {
    res = await v.parse(cand.bytes, cand.text, opts);
  } catch (e) {
    res = emptyResult(v.label);
    res.warnings.push('Decoder failure: ' + (e && e.message ? e.message : String(e)));
  }
  if (!res) { res = emptyResult(v.label); res.warnings.push('Decoder returned nothing.'); }
  res.layers = cand.layers;
  res.viewer = v.id;
  if (cand.layerLimit || cand.limited) res.warnings.push('Unwrapping stopped at a limit; layers reached: ' + cand.layers.join(' -> '));
  applyBudget(res, budget, cand.layers);
  res.recognised = parseSucceeded(res);
  return res;
}
