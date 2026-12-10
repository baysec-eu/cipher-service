// A module whose functions are called through the catalogue (operation
// implementations): loaded on the first call, so it is not part of the
// worker's first download. lazyModule(loader, what).fn(...args) -> Promise.
import { explainImportError } from './lazyLoad.js';

export function lazyModule(loader, what) {
  let p = null;
  const load = () => {
    if (!p) p = loader().catch((e) => { p = null; throw explainImportError(e, what); });
    return p;
  };
  const cache = new Map();
  return new Proxy({}, {
    get(_, name) {
      if (typeof name !== 'string') return undefined;
      if (!cache.has(name)) {
        cache.set(name, async (...args) => {
          const m = await load();
          const fn = m[name];
          if (typeof fn !== 'function') throw new Error(`${what}: ${name} is not available`);
          return fn(...args);
        });
      }
      return cache.get(name);
    },
  });
}
