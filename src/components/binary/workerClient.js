// Small RPC client for analysis.worker.js. Falls back to running the core on
// the main thread (with yields between steps) when workers are unavailable.

let seq = 0;

// Dev server only: errors thrown by the HMR client inside a worker (reload / update messages)
// are not worker crashes. Production has no HMR client.
const DEV = !!(import.meta.env && import.meta.env.DEV);
const devClientError = (msg, file) => DEV && (/location\.reload is not a function|document is not defined/.test(String(msg || '')) || /\/@vite\/client/.test(String(file || '')));
export const FALLBACK_LIMIT = 24 * 1024 * 1024;

export class AnalysisClient {
  constructor() {
    this.pending = new Map();
    this.worker = null;
    this.fallback = false;
    this.start();
  }

  start() {
    try {
      this.worker = new Worker(new URL('./analysis.worker.js', import.meta.url), { type: 'module' });
      this.ready = false;
      this.worker.onmessage = (ev) => this.onMessage(ev.data);
      this.worker.onerror = (e) => {
        if (e && e.preventDefault) e.preventDefault();
        if (e && devClientError(e.message, e.filename)) return; // dev HMR client noise: keep the worker and its pending calls
        // Only a worker that never loaded switches analysis to the main thread;
        // a crash at run time fails the pending calls and restarts the worker.
        if (!this.ready) this.fallback = true;
        for (const [, p] of this.pending) p.reject({ code: this.fallback ? 'WORKER' : 'WORKER_CRASH', message: (e && e.message) || 'worker failed' });
        this.pending.clear();
        if (!this.fallback) { try { this.worker.terminate(); } catch { /* gone */ } this.start(); }
      };
    } catch {
      this.fallback = true;
    }
  }

  onMessage(msg) {
    if (msg.type === 'ready') { this.ready = true; return; }
    if (msg.type === 'fatal' && msg.error && devClientError(msg.error.message, msg.error.stack)) return;
    if (msg.type === 'fatal') {
      // eslint-disable-next-line no-console
      console.warn('File Analyzer worker error:', msg.error && msg.error.message, msg.error && msg.error.stack);
      const p = this.pending.get(msg.id);
      if (p && p.onPartial) p.onPartial('workerError', msg.error);
      return;
    }
    const p = this.pending.get(msg.id);
    if (!p) return;
    if (msg.type === 'partial') { if (p.onPartial) p.onPartial(msg.key, msg.value); return; }
    this.pending.delete(msg.id);
    if (msg.type === 'error') p.reject(msg.error);
    else p.resolve(msg.value);
  }

  /** Abort everything in flight (terminates and restarts the worker). */
  reset() {
    for (const [, p] of this.pending) p.reject({ code: 'CANCELLED', message: 'cancelled' });
    this.pending.clear();
    if (this.worker) this.worker.terminate();
    this.worker = null;
    if (!this.fallback) this.start();
  }

  call(cmd, args, onPartial) {
    if (this.fallback || !this.worker) return this.callLocal(cmd, args, onPartial);
    const id = ++seq;
    return new Promise((resolve, reject) => {
      this.pending.set(id, { resolve, reject, onPartial });
      try {
        this.worker.postMessage({ id, cmd, ...args });
      } catch (e) {
        this.pending.delete(id);
        reject({ code: 'POST', message: String(e && e.message ? e.message : e) });
      }
    }).catch((e) => {
      if (e && e.code === 'WORKER') { this.fallback = true; return this.callLocal(cmd, args, onPartial); }
      throw e;
    });
  }

  async callLocal(cmd, args, onPartial) {
    if (typeof Blob !== 'undefined' && args.bytes instanceof Blob) args = { ...args, bytes: new Uint8Array(await args.bytes.arrayBuffer()) };
    if (Array.isArray(args.args)) args = { ...args, args: await Promise.all(args.args.map(async (v) => (typeof Blob !== 'undefined' && v instanceof Blob ? new Uint8Array(await v.arrayBuffer()) : v))) };
    const core = await import('./lib/core.js');
    const MODULES = { ...import.meta.glob('../../lib/binary/*.js'), ...import.meta.glob('../../lib/docs/*.js') };
    const loadModule = async (p) => (MODULES[`../../lib/${p}`] ? MODULES[`../../lib/${p}`]() : null);
    this.local = this.local || new Map();
    const yieldNow = () => new Promise((r) => setTimeout(r, 0));
    if (cmd === 'analyze') {
      // without a worker the analysis blocks the page: large files need an explicit go-ahead
      if (args.bytes.length > FALLBACK_LIMIT && !(args.opts && args.opts.forceMainThread)) throw { code: 'FALLBACK_BIG', message: 'large file without a background worker', size: args.bytes.length };
      const entry = { bytes: args.bytes, listing: null };
      this.local.set(args.nodeId, entry);
      await core.analyze(args.bytes, args.name, { ...args.opts, loadModule, cache: (l) => { entry.listing = l; } }, (k, v) => { if (onPartial) onPartial(k, v); });
      await yieldNow();
      return undefined;
    }
    if (cmd.startsWith('fx.')) {
      const fxv = await import('./lib/forensicView.js');
      const fn = fxv[cmd.slice(3)];
      if (typeof fn !== 'function') throw { code: 'BAD_CMD', message: cmd };
      await yieldNow();
      try { return await fn(...(args.args || [])); } catch (e) { throw { code: e.code || 'ERROR', message: String(e.message || e) }; }
    }
    if (cmd.startsWith('dis.')) {
      const dis = await import('./lib/disasmCore.js');
      this.listings = this.listings || new Map();
      if (cmd === 'dis.run') {
        const r = await dis.buildListing(args.bytes, args.opts || {}, (p) => { if (onPartial) onPartial('progress', p); });
        if (r.listing) { this.listings.clear(); this.listings.set(args.key, r.listing); }
        return r.summary;
      }
      const L = this.listings.get(args.key);
      if (!L) throw { code: 'MISSING', message: 'listing not loaded' };
      if (cmd === 'dis.rows') return dis.rows(L, args.from, args.to);
      if (cmd === 'dis.find') return L.find(args.address);
      if (cmd === 'dis.search') return dis.search(L, args.q, args.from, args.backwards);
      if (cmd === 'dis.callers') return dis.callers(L, args.name);
      if (cmd === 'dis.text') return dis.text(L, args.from, args.to);
    }
    if (cmd === 'analyzer') {
      await yieldNow();
      return core.runAnalyzer(args.bytes, args.analyzer, loadModule, (p) => { if (onPartial) onPartial('progress', p); });
    }
    if (cmd === 'reports') return core.textReports(args.bytes, args.name, { ...args.opts, loadModule, analyzerModules: args.modules || [] });
    const c = this.local.get(args.nodeId);
    if (!c) throw { code: 'MISSING', message: 'not cached' };
    try {
      if (cmd === 'extract') {
        if (!c.listing) c.listing = core.openArchive(c.bytes, args.kind, args.name || '');
        const r = core.extractEntry(c.bytes, c.listing, args.index, { password: args.password, limit: args.limit });
        return { bytes: r.bytes.slice(), warnings: r.warnings };
      }
      if (cmd === 'entryInfo') {
        const batch = [];
        for (const i of args.indices) {
          try { batch.push(core.entryInfo(c.bytes, c.listing, i, args.limit)); } catch (e) { batch.push({ index: i, error: e.message, code: e.code }); }
          if (batch.length >= 40) { onPartial('entries', batch.splice(0)); await yieldNow(); }
        }
        if (batch.length) onPartial('entries', batch);
        return undefined;
      }
    } catch (e) {
      throw { code: e.code || 'ERROR', message: String(e.message || e), limit: e.limit };
    }
    throw { code: 'BAD_CMD', message: cmd };
  }
}
