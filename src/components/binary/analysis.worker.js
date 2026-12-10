// Web Worker running the File Analyzer core off the main thread.
// Protocol: { id, cmd, ...args } -> { id, type: 'partial'|'done'|'error', ... }

import './devWorkerGuard.js'; // must stay the first import: guards against the dev server's HMR client (dev only)
import '../../polyfills.js';
import { analyze, runAnalyzer, textReports, entryInfo, extractEntry, openArchive } from './lib/core.js';
import { ANALYZERS } from './lib/analyzerSpecs.js';
import * as dis from './lib/disasmCore.js';
import * as fxv from './lib/forensicView.js';

// disassembly listings held in this worker: key -> Listing (the view fetches windows of rows)
const listings = new Map();

const MODULES = {
  ...import.meta.glob('../../lib/binary/*.js'),
  ...import.meta.glob('../../lib/docs/*.js'),
  ...import.meta.glob('../../lib/disasm/index.js'),
};
const loadModule = async (p) => {
  const key = `../../lib/${p}`;
  const loader = MODULES[key];
  if (!loader) return null;
  return loader();
};

// nodeId -> { bytes, listing }
const cache = new Map();
const remember = (id, entry) => {
  cache.delete(id);
  cache.set(id, entry);
  while (cache.size > 12) cache.delete(cache.keys().next().value);
};

const post = (msg, transfer) => self.postMessage(msg, transfer || []);
let currentId = null;
self.addEventListener('error', (e) => { post({ id: currentId, type: 'fatal', error: { code: 'WORKER_ERROR', message: String((e && e.message) || e), stack: e && e.error && e.error.stack } }); if (e.preventDefault) e.preventDefault(); });
self.addEventListener('unhandledrejection', (e) => { post({ id: currentId, type: 'fatal', error: { code: 'WORKER_ERROR', message: String((e.reason && e.reason.message) || e.reason), stack: e.reason && e.reason.stack } }); if (e.preventDefault) e.preventDefault(); });
post({ type: 'ready' });

function errInfo(e) {
  return { code: (e && e.code) || 'ERROR', message: String(e && e.message ? e.message : e), limit: e && e.limit };
}

// The page may pass the original File (a Blob) instead of its bytes: reading it here avoids
// copying the whole buffer on the page's thread (a 1 GB copy blocks the page for over a second).
const asBytes = async (v) => (typeof Blob !== 'undefined' && v instanceof Blob ? new Uint8Array(await v.arrayBuffer()) : v);

self.onmessage = async (ev) => {
  const { id, cmd } = ev.data;
  currentId = id;
  try {
    if (ev.data.bytes instanceof Blob) ev.data.bytes = await asBytes(ev.data.bytes);
    if (Array.isArray(ev.data.args)) ev.data.args = await Promise.all(ev.data.args.map(asBytes));
    if (cmd === 'analyze') {
      const { nodeId, bytes, name, opts } = ev.data;
      const entry = { bytes, listing: null };
      remember(nodeId, entry);
      await analyze(bytes, name, { ...opts, loadModule, cache: (l) => { entry.listing = l; } }, (key, value) => post({ id, type: 'partial', key, value }));
      post({ id, type: 'done' });
      return;
    }
    if (cmd === 'winCapsFull') {
      // shell-string cross-references without a time budget ("Compute now"; cancelled by terminating this worker)
      const wc = await import('../../lib/binary/winCapabilities.js');
      const { sanitize } = await import('./lib/core.js');
      const value = sanitize(await wc.analyzeWinCapabilities(ev.data.bytes, { xrefBudgetMs: 0 }));
      post({ id, type: 'done', value });
      return;
    }
    if (cmd === 'analyzer') {
      const { bytes, analyzer } = ev.data;
      const value = await runAnalyzer(bytes, analyzer, loadModule, (p) => post({ id, type: 'partial', key: 'progress', value: p }));
      post({ id, type: 'done', value });
      return;
    }
    if (cmd.startsWith('fx.')) {
      // forensic views: fx.<function>(...args); byte results are transferred
      const fn = fxv[cmd.slice(3)];
      if (typeof fn !== 'function') { post({ id, type: 'error', error: { code: 'BAD_CMD', message: cmd } }); return; }
      const value = await fn(...(ev.data.args || []));
      const tr = value && value.data instanceof Uint8Array ? [value.data.buffer] : value instanceof Uint8Array ? [value.buffer] : [];
      post({ id, type: 'done', value }, tr);
      return;
    }
    if (cmd.startsWith('dis.')) {
      if (cmd === 'dis.run') {
        const { key, bytes, opts } = ev.data;
        const r = await dis.buildListing(bytes, opts || {}, (p) => post({ id, type: 'partial', key: 'progress', value: p }));
        if (r.listing) { listings.delete(key); listings.set(key, r.listing); while (listings.size > 3) listings.delete(listings.keys().next().value); }
        post({ id, type: 'done', value: r.summary });
        return;
      }
      const L = listings.get(ev.data.key);
      if (!L) { post({ id, type: 'error', error: { code: 'MISSING', message: 'listing not loaded' } }); return; }
      let value = null;
      if (cmd === 'dis.rows') value = dis.rows(L, ev.data.from, ev.data.to);
      else if (cmd === 'dis.find') value = L.find(ev.data.address);
      else if (cmd === 'dis.search') value = dis.search(L, ev.data.q, ev.data.from, ev.data.backwards);
      else if (cmd === 'dis.callers') value = dis.callers(L, ev.data.name);
      else if (cmd === 'dis.text') value = dis.text(L, ev.data.from, ev.data.to);
      post({ id, type: 'done', value });
      return;
    }
    if (cmd === 'load') {
      remember(ev.data.nodeId, { bytes: ev.data.bytes, listing: null });
      post({ id, type: 'done' });
      return;
    }
    const c = cache.get(ev.data.nodeId);
    if (!c && cmd !== 'reports') { post({ id, type: 'error', error: { code: 'MISSING', message: 'not cached' } }); return; }
    if (cmd === 'reports') {
      const { bytes, name, opts, modules } = ev.data;
      const list = await textReports(bytes, name, { ...opts, loadModule, analyzerModules: modules || [] });
      post({ id, type: 'done', value: list });
    } else if (cmd === 'extract') {
      const { index, password, limit } = ev.data;
      if (!c.listing) c.listing = openArchive(c.bytes, ev.data.kind, ev.data.name || '');
      const r = extractEntry(c.bytes, c.listing, index, { password, limit });
      const out = r.bytes.slice();
      post({ id, type: 'done', value: { bytes: out, warnings: r.warnings } }, [out.buffer]);
    } else if (cmd === 'entryInfo') {
      const { indices, limit } = ev.data;
      const batch = [];
      for (const i of indices) {
        try { batch.push(entryInfo(c.bytes, c.listing, i, limit)); } catch (e) { batch.push({ index: i, error: errInfo(e).message, code: errInfo(e).code }); }
        if (batch.length >= 40) { post({ id, type: 'partial', key: 'entries', value: batch.splice(0) }); }
      }
      if (batch.length) post({ id, type: 'partial', key: 'entries', value: batch });
      post({ id, type: 'done' });
    } else if (cmd === 'strRefs') {
      // code references to one string (Strings tab "References"): bounded so a huge image cannot hang the worker
      const dm = await import('../../lib/disasm/index.js');
      const res = await dm.stringReferences(c.bytes, { needles: [ev.data.needle], maxRefs: 200, deadlineMs: 15000 });
      const x = (res.results || [])[0] || { refs: [], strings: [] };
      post({ id, type: 'done', value: { truncated: !!(x.truncated || res.truncated), refs: (x.refs || []).map((f) => ({ address: f.address, string: f.string, fn: f.function ? (f.function.display || f.function.name || null) : null })), strings: (x.strings || []).slice(0, 20) } });
    } else if (cmd === 'decodePayload') {
      const m = await loadModule('binary/xorSearch.js');
      const out = m && m.decodePayload ? m.decodePayload(c.bytes, ev.data.hit) : null;
      const bytes = out instanceof Uint8Array ? out : out && out.bytes instanceof Uint8Array ? out.bytes : null;
      if (!bytes) throw Object.assign(new Error('Decoding is not available for this hit'), { code: 'UNSUPPORTED' });
      const copy = bytes.slice();
      post({ id, type: 'done', value: copy }, [copy.buffer]);
    } else if (cmd === 'find') {
      const { pattern, from, backwards } = ev.data;
      const b = c.bytes;
      const n = pattern.length;
      let hit = -1;
      if (n) {
        if (!backwards) {
          outer: for (let i = Math.max(0, from); i + n <= b.length; i++) {
            if (b[i] !== pattern[0]) continue;
            for (let k = 1; k < n; k++) if (b[i + k] !== pattern[k]) continue outer;
            hit = i; break;
          }
        } else {
          outer2: for (let i = Math.min(from, b.length - n); i >= 0; i--) {
            if (b[i] !== pattern[0]) continue;
            for (let k = 1; k < n; k++) if (b[i + k] !== pattern[k]) continue outer2;
            hit = i; break;
          }
        }
      }
      let count = 0;
      if (ev.data.countAll && n) {
        for (let i = 0; i + n <= b.length; i++) {
          if (b[i] !== pattern[0]) continue;
          let ok = true;
          for (let k = 1; k < n; k++) if (b[i + k] !== pattern[k]) { ok = false; break; }
          if (ok) count++;
        }
      }
      post({ id, type: 'done', value: { hit, count } });
    } else {
      post({ id, type: 'error', error: { code: 'BAD_CMD', message: cmd } });
    }
  } catch (e) {
    post({ id, type: 'error', error: errInfo(e) });
  }
};

export const ANALYZER_IDS = ANALYZERS.map((a) => a.id);
