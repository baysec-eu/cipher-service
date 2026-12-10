// Steganography analysis worker: loads a library module lazily and runs one
// structured function on the posted input. A missing module or function, or a
// thrown error, comes back as { ok: false } so one analyser never breaks others.
import './stegoWorkerDevGuard.js';
import '../polyfills.js';
const MODULES = {
  ...import.meta.glob('../lib/steganography/*.js'),
  ...import.meta.glob('../lib/stegformats/*.js'),
  ...import.meta.glob('../lib/forensics/*.js'),
  ...import.meta.glob('../lib/security/unicodeStego.js'),
  ...import.meta.glob('../lib/stegjpeg/*.js'),
  ...import.meta.glob('../lib/stegpixel/*.js'),
  ...import.meta.glob('../lib/stegdetect/*.js'),
  ...import.meta.glob('../lib/stegaudio/*.js'),
};

// Same pixel ceiling as the view (about 100 megapixels: the base64 pixel carrier's string limit).
const budget = MODULES['../lib/stegpixel/imageDecode.js'];
if (budget) budget().then((m) => { if (m.setPixelBudget) m.setPixelBudget(100e6); }).catch(() => {});

self.onmessage = async (e) => {
  const { id, modules, fns, args } = e.data;
  try {
    let fn = null;
    for (const p of modules) {
      const loader = MODULES[`../lib/${p}`];
      if (!loader) continue;
      const mod = await loader();
      fn = fns.map((n) => mod[n]).find((f) => typeof f === 'function');
      if (fn) break;
    }
    if (!fn) { self.postMessage({ id, ok: false, missing: true, error: 'analyser module not available' }); return; }
    // Long analysers report progress through globalThis.__stegProgress (throttled to ~4 per second).
    let lastP = 0;
    globalThis.__stegProgress = (f, partial) => { const now = Date.now(); if (partial || now - lastP > 250) { lastP = now; self.postMessage({ id, progress: f, partial }); } };
    // Blob arguments ({ __blob }) are read here: the page posts the File handle, not a copy of its bytes.
    for (let i = 0; i < args.length; i++) if (args[i] && args[i].__blob instanceof Blob) args[i] = new Uint8Array(await args[i].__blob.arrayBuffer());
    const result = await fn(...args);
    globalThis.__stegProgress = null;
    try { self.postMessage({ id, ok: true, result }); } catch (cloneErr) { self.postMessage({ id, ok: true, result: JSON.parse(JSON.stringify(result, (k, v) => (typeof v === 'function' ? undefined : v))) }); }
  } catch (err) {
    self.postMessage({ id, ok: false, error: (err && err.message) || String(err) });
  }
};
