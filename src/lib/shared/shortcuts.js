// Global keyboard shortcuts and the per-view registry behind them. Plain
// module, no React; tested in tests/shell.test.mjs. React views use the
// useViewShortcuts() hook in src/components/shared/useViewShortcuts.js.
//
// Global keys (handled once, by the shell):
//   /                 focus the current view's search
//   Ctrl/Cmd+Enter    run the current view's primary action
//   ?                 open the shortcut list
//   Esc               close the shortcut list / Send to menu (views close their own overlays)
// Keys typed in a text field are left alone, except Ctrl/Cmd+Enter and Esc.
// A view that already handled a key (event.defaultPrevented) wins.

export const GLOBAL_SHORTCUTS = [
  { keys: '/', label: 'Focus search' },
  { keys: 'Ctrl+Enter', label: 'Run the primary action' },
  { keys: '?', label: 'Show shortcuts' },
  { keys: 'Esc', label: 'Close the open menu or panel' },
  { keys: 'Alt+Left', label: 'Previous view (browser Back)' },
];

const views = new Map(); // viewId -> [{ token, search, run, runLabel, shortcuts }]
const subs = new Set();
let token = 0;
const notify = () => { for (const fn of [...subs]) fn(); };

/**
 * Register what a view offers. Any field is optional:
 *   search()     focus the view's search field
 *   run()        run its primary action (return false when there is nothing to run)
 *   runLabel     'Run recipe', 'Auto-solve', ... (shown in the shortcut list)
 *   shortcuts    [{ keys: 'Ctrl+Z', label: 'Undo' }, ...] view-specific keys for the list
 * Several registrations for one view stack: the newest action wins, shortcut lists are merged.
 * Returns an unregister function.
 */
export function registerView(viewId, entry) {
  const t = ++token;
  const list = views.get(viewId) || [];
  list.push({ token: t, ...entry });
  views.set(viewId, list);
  notify();
  return () => {
    const l = views.get(viewId);
    if (!l) return;
    const i = l.findIndex((x) => x.token === t);
    if (i >= 0) l.splice(i, 1);
    if (!l.length) views.delete(viewId);
    notify();
  };
}

/** Merged registration of a view: { search, run, runLabel, shortcuts }. */
export function viewEntry(viewId) {
  const l = views.get(viewId) || [];
  const out = { search: null, run: null, runLabel: '', shortcuts: [] };
  for (const e of l) {
    if (typeof e.search === 'function') out.search = e.search;
    if (typeof e.run === 'function') { out.run = e.run; if (e.runLabel) out.runLabel = e.runLabel; }
    if (Array.isArray(e.shortcuts)) for (const s of e.shortcuts) if (!out.shortcuts.some((x) => x.keys === s.keys && x.label === s.label)) out.shortcuts.push(s);
  }
  return out;
}

/** Re-render hook for the shortcut list. Returns an unsubscribe function. */
export function onRegistryChange(fn) { subs.add(fn); return () => subs.delete(fn); }

/** True for elements where typed characters belong to the element. */
export function isTypingTarget(el) {
  if (!el || !el.tagName) return false;
  if (el.isContentEditable) return true;
  const tag = String(el.tagName).toUpperCase();
  if (tag === 'TEXTAREA' || tag === 'SELECT') return true;
  if (tag !== 'INPUT') return false;
  const type = String(el.type || 'text').toLowerCase();
  return !['button', 'submit', 'reset', 'checkbox', 'radio', 'range', 'color', 'file', 'image'].includes(type);
}

/**
 * Global action for a keydown event, or null:
 * 'search' | 'run' | 'help' | 'escape'. Pure: works on any { key, ctrlKey, metaKey, altKey, target, defaultPrevented, isComposing }.
 */
export function classifyKey(e) {
  if (!e || e.defaultPrevented || e.isComposing) return null;
  const mod = e.ctrlKey || e.metaKey;
  if (e.key === 'Enter' && mod && !e.altKey) return 'run';
  if (e.key === 'Escape') return 'escape';
  if (mod || e.altKey) return null;
  if (isTypingTarget(e.target)) return null;
  if (e.key === '/') return 'search';
  if (e.key === '?') return 'help';
  return null;
}

/** Shown key name for the platform (Ctrl -> Cmd on Apple devices). */
export function keyLabel(keys, apple = typeof navigator !== 'undefined' && /Mac|iPhone|iPad/.test(navigator.platform || navigator.userAgent || '')) {
  return apple ? String(keys).replace(/\bCtrl\b/g, 'Cmd') : String(keys);
}

/** Test helper. */
export function _resetShortcuts() { views.clear(); subs.clear(); token = 0; }
