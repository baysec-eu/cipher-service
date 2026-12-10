// Operations contributed by self-contained analysis modules (see
// extensionModules.js for the list). Each module is loaded on first use of one
// of its operations, so neither the page nor the worker's first download
// carries them. Metadata and parameter definitions come from the generated
// extensionParamsCatalog.js (scripts/gen-op-catalog.mjs).
import { EXTENSION_OPS as META, EXTENSION_PARAMS, EXTENSION_LOADERS } from './extensionParamsCatalog.js';
import { explainImportError } from './lazyLoad.js';

const loaded = new Map(); // module index -> Promise<Map(id -> func)>

function loadModule(i) {
  if (!loaded.has(i)) {
    loaded.set(i, EXTENSION_LOADERS[i]().then((m) => new Map((m.OPS || []).map((op) => [op.id, op.func])), (e) => {
      loaded.delete(i); // a failed load (offline) may be retried
      throw explainImportError(e, 'this operation');
    }));
  }
  return loaded.get(i);
}

export { EXTENSION_PARAMS };

export const EXTENSION_OPS = META.map((m) => ({
  id: m.id,
  name: m.name,
  type: m.type,
  category: m.category,
  params: m.params,
  // The catalogue calls func(input, ...positional parameter values).
  func: async (...args) => {
    const fn = (await loadModule(m.mod)).get(m.id);
    if (!fn) throw new Error(`operation ${m.id} is missing from its module`);
    return fn(...args);
  },
}));

/** Load the module of an extension operation ahead of use (e.g. before a run). */
export function preloadExtensionOp(id) {
  const m = META.find((x) => x.id === id);
  return m ? loadModule(m.mod) : Promise.resolve(null);
}
