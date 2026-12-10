// Detection and parsing for the structured data viewer. Runs inside
// structured.worker.js, or on the main thread when workers are unavailable.
// The decoder registry is optional: a missing registry means no formats.

const REG = import.meta.glob('../../lib/viewers/registry.js');
const UNWRAP = import.meta.glob('../../lib/viewers/unwrap.js');
const COMMON = import.meta.glob('../../lib/viewers/common.js');
import { packTree, indexFromKids } from './treeModel.js';

// Below this the best reading is offered as "possible", not opened.
const OPEN_THRESHOLD = 0.5;

let regPromise = null;
async function registry() {
  if (!regPromise) {
    const load = REG['../../lib/viewers/registry.js'];
    regPromise = load ? load().catch(() => null) : Promise.resolve(null);
  }
  return regPromise;
}

async function unwrapFn() {
  const load = UNWRAP['../../lib/viewers/unwrap.js'];
  if (!load) return null;
  try { return (await load()).unwrap; } catch { return null; }
}

const TE = new TextEncoder();

export async function listFormats() {
  const reg = await registry();
  if (!reg) return { formats: [], errors: ['Decoder registry is not available'] };
  try {
    // inputs: the options a decoder declares (key, password, challenge ...) when it does
    const formats = (await reg.allViewers()).map((v) => ({ id: v.id, label: v.label, group: v.group, inputs: Array.isArray(v.inputs) ? v.inputs.map((i) => ({ ...i })) : undefined }));
    let limits = null;
    const lc = COMMON['../../lib/viewers/common.js'];
    if (lc) { try { const m = await lc(); if (m.DEFAULT_LIMITS) limits = { ...m.DEFAULT_LIMITS }; } catch { /* none */ } }
    return { formats, limits, errors: reg.loadErrors ? reg.loadErrors() : [] };
  } catch (e) {
    return { formats: [], errors: [String((e && e.message) || e)] };
  }
}

async function detectRows(input, extra) {
  const reg = await registry();
  if (!reg) return [];
  try { return await reg.detectAll(input, extra && extra.limits ? { limits: extra.limits } : {}); } catch { return []; }
}

const rowOut = (r) => ({
  id: r.viewer.id, label: r.viewer.label, group: r.viewer.group, confidence: r.confidence, layers: r.layers || [],
  parsed: r.parsed, state: r.state,
  weak: typeof r.recognised === 'boolean' ? !r.recognised : (r.confidence < OPEN_THRESHOLD || r.parsed === false),
});

export async function detect(input, extra) {
  return (await detectRows(input, extra)).map(rowOut);
}

// Bytes and text of the unwrap candidate a result was parsed from.
async function candidateOf(input, layers) {
  const unwrap = await unwrapFn();
  const key = (layers || []).join('|');
  if (unwrap) {
    try {
      const c = unwrap(input).find((x) => x.layers.join('|') === key);
      if (c) return c;
    } catch { /* fall through */ }
  }
  if (input instanceof Uint8Array) return { bytes: input, text: null, layers: [] };
  const s = input == null ? '' : String(input);
  return { bytes: TE.encode(s), text: s, layers: [] };
}

export async function parse(input, id, layers, extra) {
  const reg = await registry();
  if (!reg) throw Object.assign(new Error('Decoder registry is not available'), { code: 'NO_REGISTRY' });
  const res = await reg.parseWith(id, input, { ...(extra || {}), ...(Array.isArray(layers) ? { layers } : {}) });
  const cand = await candidateOf(input, res.layers || layers || []);
  // Results carry only plain data; drop anything the structured clone cannot copy.
  return slim({ result: sanitize(res), bytes: cand.bytes, text: cand.text });
}

// The candidate text is only needed when there is no canonical text or it is
// small (token layout); bytes are copied so posting can transfer them.
function slim(p) {
  const text = typeof p.result.text === 'string' && p.text != null && p.text.length > 1048576 ? null : p.text;
  const bytes = p.bytes && p.bytes.length > 65536 ? p.bytes.slice() : p.bytes;
  return { result: p.result, bytes, text };
}

function sanitize(res) {
  const out = {
    ok: !!res.ok, format: res.format || '', summary: res.summary || [],
    findings: res.findings || [], warnings: res.warnings || [], layers: res.layers || [], viewer: res.viewer || '',
    packed: packTree(res.tree), tree: null,
    text: typeof res.text === 'string' ? res.text : undefined,
    json: typeof res.json === 'string' ? res.json : undefined,
    pretty: typeof res.pretty === 'string' ? res.pretty : undefined,
    embedded: (res.embedded || []).map((e) => ({ label: e.label, hint: e.hint, text: typeof e.text === 'string' ? e.text : undefined, bytes: e.bytes instanceof Uint8Array ? e.bytes : undefined })),
  };
  if (out.packed) {
    out.packed.index = indexFromKids(out.packed.kids);
    let raw = 0;
    for (let i = 1; i < out.packed.off.length; i++) if (out.packed.off[i] >= 0) raw++;
    out.packed.index.rawCount = raw;
  }
  return out;
}

// Decompression / layer limits hit while unwrapping (so a bomb is reported even
// when nothing was recognised).
async function limitEvents(input, extra) {
  const lu = UNWRAP['../../lib/viewers/unwrap.js'];
  const lc = COMMON['../../lib/viewers/common.js'];
  if (!lu || !lc) return [];
  try {
    const [{ unwrap }, { makeBudget }] = await Promise.all([lu(), lc()]);
    if (!makeBudget) return [];
    const b = makeBudget(extra && extra.limits);
    unwrap(input, b);
    return (b.events || []).map((e) => ({ kind: e.kind, message: e.message, layer: e.layer, bytes: e.bytes, ratio: e.ratio }));
  } catch { return []; }
}

export async function detectAndParse(input, forced, extra) {
  const rows = await detectRows(input, extra);
  const ranked = rows.map(rowOut);
  const notes = Array.isArray(rows.notes) ? rows.notes.slice() : [];
  if (forced) {
    const row = ranked.find((r) => r.id === forced.id);
    const parsed = await parse(input, forced.id, forced.layers || (row && row.layers), extra);
    return { ranked, parsed, notes };
  }
  const best = rows[0];
  // a weak best guess is shown as a candidate to click, not opened
  if (!best || ranked[0].weak) return { ranked, parsed: null, notRecognised: true, notes, limitEvents: notes.length ? [] : await limitEvents(input, extra) };
  const hasOpts = extra && Object.keys(extra).some((k) => extra[k] !== undefined && extra[k] !== null && extra[k] !== '');
  if (best.result && best.candidate && !hasOpts) {
    const res = best.result;
    res.layers = best.candidate.layers;
    res.viewer = best.viewer.id;
    return { ranked, notes, parsed: slim({ result: sanitize(res), bytes: best.candidate.bytes, text: best.candidate.text }) };
  }
  return { ranked, notes, parsed: await parse(input, best.viewer.id, best.layers, extra) };
}
