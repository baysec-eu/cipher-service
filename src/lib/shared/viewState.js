// Top-level view <-> URL mapping (plain module, no React; tested in tests/shell.test.mjs).
//
// A view is { tab, mode }: tab is the internal view id used by App.jsx
// ('encoder' | 'substitution' | 'steganography' | 'binary' | 'structured'),
// mode is the workbench mode ('linear' | 'graph') and only matters for 'encoder'.
// The URL carries one ?view= value: linear, graph, substitution, steganography,
// files or data. Every other query parameter and the hash (#recipe= share
// links) are kept untouched.

export const TABS = ['encoder', 'substitution', 'steganography', 'binary', 'structured'];

// ?view= value -> view. Old and alternative spellings are accepted.
const ALIASES = {
  linear: { tab: 'encoder', mode: 'linear' },
  workbench: { tab: 'encoder', mode: 'linear' },
  encoder: { tab: 'encoder', mode: 'linear' },
  graph: { tab: 'encoder', mode: 'graph' },
  substitution: { tab: 'substitution' },
  steganography: { tab: 'steganography' },
  stego: { tab: 'steganography' },
  files: { tab: 'binary' },
  binary: { tab: 'binary' },
  data: { tab: 'structured' },
  structured: { tab: 'structured' },
};

/** View named by a query string ('?view=files&x=1' or a URLSearchParams); null when none or unknown. */
export function parseView(search) {
  let v = null;
  try {
    const params = typeof search === 'string' ? new URLSearchParams(search) : search;
    v = params && params.get('view');
  } catch { v = null; }
  const hit = v && ALIASES[String(v).toLowerCase()];
  return hit ? { tab: hit.tab, mode: hit.mode || null } : null;
}

/** The ?view= value for a view. */
export function viewParam(tab, mode) {
  if (tab === 'encoder') return mode === 'graph' ? 'graph' : 'linear';
  if (tab === 'binary') return 'files';
  if (tab === 'structured') return 'data';
  return tab;
}

/** Same URL (path, other query parameters, hash) with ?view= set, as path + query + hash. Accepts a full href or a path. */
export function urlWithView(href, tab, mode) {
  const u = new URL(href, 'http://local.invalid');
  u.searchParams.set('view', viewParam(tab, mode));
  return `${u.pathname}${u.search}${u.hash}`;
}

/** Initial view: the URL wins, then the fallback (Linear workbench). */
export function initialView(search, fallback = { tab: 'encoder', mode: 'linear' }) {
  const v = parseView(search);
  return { tab: v ? v.tab : fallback.tab, mode: v && v.mode ? v.mode : fallback.mode };
}

/** Human name of a view (for headings, the shortcut list and announcements). */
export function viewName(tab, mode) {
  if (tab === 'encoder') return mode === 'graph' ? 'Workbench - Graph' : 'Workbench - Linear';
  return { substitution: 'Substitution', steganography: 'Steganography', binary: 'Files', structured: 'Data' }[tab] || tab;
}

/**
 * Small history controller around pushState / popstate, so App.jsx keeps one
 * call per switch. `win` is injectable for tests.
 *   const h = createViewHistory(window, (view) => apply(view));
 *   h.push(tab, mode)   // on every user switch (no-op when unchanged)
 *   h.dispose()
 */
export function createViewHistory(win, onPop) {
  const current = () => win.location.pathname + win.location.search + win.location.hash;
  const onPopState = () => { const v = parseView(win.location.search); onPop(v || { tab: 'encoder', mode: 'linear' }); };
  win.addEventListener('popstate', onPopState);
  return {
    push(tab, mode) {
      const next = urlWithView(current(), tab, mode);
      if (next === current()) return false;
      win.history.pushState({ cipherView: viewParam(tab, mode) }, '', next);
      return true;
    },
    replace(tab, mode) {
      const next = urlWithView(current(), tab, mode);
      if (next !== current()) win.history.replaceState({ cipherView: viewParam(tab, mode) }, '', next);
    },
    dispose() { win.removeEventListener('popstate', onPopState); },
  };
}
