// Dev only: when the dev server's socket is unavailable, its client code may try
// location.reload(), which does not exist in a worker. A no-op keeps analyses
// running; production builds contain no dev client at all.
if (import.meta.env && import.meta.env.DEV && typeof document === 'undefined') {
  try { const proto = Object.getPrototypeOf(self.location); if (!('reload' in self.location)) Object.defineProperty(proto, 'reload', { value() {}, configurable: true }); } catch (e) { /* ignore */ }
}
