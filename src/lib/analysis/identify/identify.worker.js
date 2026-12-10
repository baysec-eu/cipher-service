// Worker entry for the identify engine (lazy, same origin, no network).
// Messages: { id, input: string | Uint8Array, opts } -> { id, type: 'result', value } | { id, type: 'error', error }
import { identify } from './index.js';

self.onmessage = async (ev) => {
  const { id, input, opts } = ev.data || {};
  try {
    const value = await identify(input, opts || {});
    self.postMessage({ id, type: 'result', value });
  } catch (e) {
    self.postMessage({ id, type: 'error', error: { message: String((e && e.message) || e) } });
  }
};
self.postMessage({ type: 'ready' });
// warm the lazily imported recognisers so the first real request stays fast
identify('warm-up', { budgetMs: 60 }).catch(() => {});
