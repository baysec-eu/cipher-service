// Large parameter values (attached files) for SAVED recipes.
//
// Saved recipes live in localStorage (key `encoder-recipes`), which browsers cap
// at about 5 MB per site. A recipe with a multi-megabyte attachment would not
// fit, so on save every string parameter longer than OFFLOAD_THRESHOLD is moved
// to IndexedDB and replaced in the stored recipe by a marker
// "cipher-attachment:<id>". Loading puts the value back. Exported recipes and
// the Recipe code panel always carry the full value inline.
//
// If IndexedDB is not available the values stay inline (and a full
// localStorage is reported to the user by RecipeStorage).

import { isBytesParam } from './paramBytes.js';

export const OFFLOAD_THRESHOLD = 256 * 1024;
export const ATTACHMENT_PREFIX = 'cipher-attachment:';
const DB_NAME = 'cipher-attachments';
const STORE = 'values';

function openDb() {
  return new Promise((resolve, reject) => {
    if (typeof indexedDB === 'undefined') { reject(new Error('IndexedDB is not available')); return; }
    const req = indexedDB.open(DB_NAME, 1);
    req.onupgradeneeded = () => { req.result.createObjectStore(STORE); };
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error || new Error('could not open IndexedDB'));
  });
}

function tx(db, mode, fn) {
  return new Promise((resolve, reject) => {
    const t = db.transaction(STORE, mode);
    const store = t.objectStore(STORE);
    const out = fn(store);
    t.oncomplete = () => resolve(out && out.result !== undefined ? out.result : out);
    t.onerror = () => reject(t.error || new Error('IndexedDB transaction failed'));
    t.onabort = () => reject(t.error || new Error('IndexedDB transaction aborted (storage full?)'));
  });
}

function mapParams(steps, fn) {
  return (steps || []).map((st) => {
    if (!st || typeof st !== 'object') return st;
    const out = { ...st };
    if (Array.isArray(st.steps)) out.steps = mapParams(st.steps, fn);
    if (st.params && typeof st.params === 'object') {
      out.params = {};
      for (const [k, v] of Object.entries(st.params)) out.params[k] = fn(v);
    }
    return out;
  });
}

/** Collect attachment ids referenced by a stored recipe. */
export function attachmentIds(steps) {
  const ids = [];
  mapParams(steps, (v) => { if (typeof v === 'string' && v.startsWith(ATTACHMENT_PREFIX)) ids.push(v.slice(ATTACHMENT_PREFIX.length)); return v; });
  return ids;
}

/** Move large values to IndexedDB. Returns { steps, moved } (moved = number of values). */
export async function offloadLargeParams(steps) {
  const big = [];
  const stored = mapParams(steps, (v) => {
    if ((typeof v === 'string' && v.length > OFFLOAD_THRESHOLD) || isBytesParam(v)) {
      const id = `${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 10)}`;
      big.push([id, v]);
      return ATTACHMENT_PREFIX + id;
    }
    return v;
  });
  if (!big.length) return { steps, moved: 0 };
  const db = await openDb();
  try {
    await tx(db, 'readwrite', (s) => { for (const [id, v] of big) s.put(v, id); });
  } finally { db.close(); }
  return { steps: stored, moved: big.length };
}

/** Put offloaded values back. Returns { steps, missing } (missing = ids not found). */
export async function restoreLargeParams(steps) {
  const ids = attachmentIds(steps);
  if (!ids.length) return { steps, missing: [] };
  const found = new Map();
  const db = await openDb();
  try {
    for (const id of ids) {
      const v = await tx(db, 'readonly', (s) => s.get(id));
      if (typeof v === 'string' || isBytesParam(v)) found.set(id, v);
    }
  } finally { db.close(); }
  const missing = ids.filter((id) => !found.has(id));
  const restored = mapParams(steps, (v) => {
    if (typeof v === 'string' && v.startsWith(ATTACHMENT_PREFIX)) {
      const id = v.slice(ATTACHMENT_PREFIX.length);
      return found.has(id) ? found.get(id) : v;
    }
    return v;
  });
  return { steps: restored, missing };
}

export async function deleteAttachments(ids) {
  if (!ids || !ids.length) return;
  const db = await openDb();
  try { await tx(db, 'readwrite', (s) => { for (const id of ids) s.delete(id); }); }
  finally { db.close(); }
}
