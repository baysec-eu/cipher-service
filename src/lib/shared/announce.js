// Screen-reader announcements through the shell's aria-live region
// (<div id="cipher-live" aria-live="polite">, rendered once by App.jsx).
//   announce('Recipe finished: 1,024 bytes');

let timer = null;

/** Announce `text` politely. Repeating the same text is announced again. */
export function announce(text) {
  if (typeof document === 'undefined') return;
  const el = document.getElementById('cipher-live');
  if (!el) return;
  clearTimeout(timer);
  el.textContent = '';
  // a fresh text node after a tick makes readers repeat identical messages
  timer = setTimeout(() => { el.textContent = String(text || ''); }, 60);
}
