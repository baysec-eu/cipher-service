/** Display helpers for function names (no dependencies: safe for the page bundle). */

// Shorten a name to max characters in the middle, keeping its last path
// component (after the last "::", "." or "/") whole when it fits.
export function midEllipsis(t, max) {
  if (!t || t.length <= max) return t;
  if (max < 6) return t.slice(0, Math.max(1, max - 1)) + '\u2026';
  let base = t.replace(/\s*\([^()]*\)$/, ''); // a trailing " (...)" suffix goes first
  if (base.length <= max) return base;
  const cut = base.includes('::') ? base.lastIndexOf('::') : Math.max(base.lastIndexOf('/'), base.lastIndexOf('.'));
  let tail = cut > 0 ? base.slice(cut) : base.slice(-Math.floor(max / 2));
  if (tail.length > max - 4) tail = tail.slice(-(max - 4));
  const head = base.slice(0, Math.max(1, max - tail.length - 1));
  return head + '\u2026' + tail;
}
