// Module worker: detection and decoding for the structured data viewer.
// Protocol: { id, cmd, ...args } -> { id, type: 'done'|'error', value }

import '../../polyfills.js';
import { listFormats, detect, parse, detectAndParse } from './core.js';

const post = (msg, transfer) => self.postMessage(msg, transfer || []);
post({ type: 'ready' });

// Hand big buffers over instead of copying them.
function transferables(v) {
  const out = new Set();
  const add = (a) => { if (a && a.buffer instanceof ArrayBuffer && a.buffer.byteLength > 65536) out.add(a.buffer); };
  const parsed = v && (v.parsed || (v.result ? v : null));
  if (parsed) {
    add(parsed.bytes);
    const pk = parsed.result && parsed.result.packed;
    if (pk) { add(pk.lens); add(pk.kids); add(pk.off); add(pk.len); if (pk.index) { add(pk.index.parent); add(pk.index.depth); add(pk.index.end); } }
  }
  return [...out];
}

self.onmessage = async (ev) => {
  const { id, cmd } = ev.data;
  try {
    let value;
    if (cmd === 'list') value = await listFormats();
    else if (cmd === 'detect') value = await detect(ev.data.input, ev.data.opts);
    else if (cmd === 'parse') value = await parse(ev.data.input, ev.data.viewer, ev.data.layers, ev.data.opts);
    else if (cmd === 'detectParse') value = await detectAndParse(ev.data.input, ev.data.forced, ev.data.opts);
    else throw Object.assign(new Error(`Unknown command ${cmd}`), { code: 'BAD_CMD' });
    post({ id, type: 'done', value }, transferables(value));
  } catch (e) {
    post({ id, type: 'error', error: { code: (e && e.code) || 'ERROR', message: String((e && e.message) || e) } });
  }
};
