// RPC client for structured.worker.js with a main-thread fallback when the
// worker cannot start (same pattern as binary/workerClient.js).

let seq = 0;

export class StructuredClient {
  constructor() {
    this.pending = new Map();
    this.worker = null;
    this.fallback = false;
    this.start();
  }

  start() {
    try {
      this.worker = new Worker(new URL('./structured.worker.js', import.meta.url), { type: 'module' });
      this.ready = false;
      this.worker.onmessage = (ev) => this.onMessage(ev.data);
      this.worker.onerror = (e) => {
        if (e && e.preventDefault) e.preventDefault();
        if (!this.ready) {
          this.fallback = true;
          // eslint-disable-next-line no-console
          console.warn('Structured viewer worker did not start; decoding on the main thread:', e && e.message);
        }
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
    const p = this.pending.get(msg.id);
    if (!p) return;
    this.pending.delete(msg.id);
    if (msg.type === 'error') p.reject(msg.error);
    else p.resolve(msg.value);
  }

  /** Cancel everything in flight (restarts the worker). */
  reset() {
    for (const [, p] of this.pending) p.reject({ code: 'CANCELLED', message: 'cancelled' });
    this.pending.clear();
    if (this.worker) this.worker.terminate();
    this.worker = null;
    if (!this.fallback) this.start();
  }

  terminate() {
    if (this.worker) this.worker.terminate();
    this.worker = null;
  }

  call(cmd, args) {
    // a terminated worker (unmount, React strict-mode remount) is started again on demand
    if (!this.fallback && !this.worker) this.start();
    if (this.fallback || !this.worker) return this.callLocal(cmd, args);
    const id = ++seq;
    return new Promise((resolve, reject) => {
      this.pending.set(id, { resolve, reject });
      try {
        this.worker.postMessage({ id, cmd, ...args });
      } catch (e) {
        this.pending.delete(id);
        reject({ code: 'POST', message: String(e && e.message ? e.message : e) });
      }
    }).catch((e) => {
      if (e && e.code === 'WORKER') { this.fallback = true; return this.callLocal(cmd, args); }
      if (e && e.code === 'POST') { return this.callLocal(cmd, args); }
      throw e;
    });
  }

  async callLocal(cmd, args) {
    const core = await import('./core.js');
    await new Promise((r) => setTimeout(r, 0));
    try {
      if (cmd === 'list') return await core.listFormats();
      if (cmd === 'detect') return await core.detect(args.input, args.opts);
      if (cmd === 'parse') return await core.parse(args.input, args.viewer, args.layers, args.opts);
      if (cmd === 'detectParse') return await core.detectAndParse(args.input, args.forced, args.opts);
    } catch (e) {
      throw { code: (e && e.code) || 'ERROR', message: String((e && e.message) || e) };
    }
    throw { code: 'BAD_CMD', message: cmd };
  }
}
