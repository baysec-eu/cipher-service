// Small browser helpers shared by the shared components (clipboard, download,
// SHA-256, sizes). No React.

/** Copy text; falls back to a hidden textarea. Resolves true on success. */
export async function copyText(t) {
  const s = String(t ?? '');
  try { await navigator.clipboard.writeText(s); return true; } catch {
    try {
      const ta = document.createElement('textarea');
      ta.value = s; ta.setAttribute('readonly', ''); ta.style.position = 'fixed'; ta.style.opacity = '0';
      document.body.appendChild(ta); ta.select(); const ok = document.execCommand('copy'); document.body.removeChild(ta);
      return !!ok;
    } catch { return false; }
  }
}

/** Save text or bytes (or a Blob) as a file download. */
export function saveFile(name, data, type) {
  const blob = typeof Blob !== 'undefined' && data instanceof Blob ? data
    : new Blob([data], { type: type || (typeof data === 'string' ? 'text/plain;charset=utf-8' : 'application/octet-stream') });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url; a.download = name || 'download';
  document.body.appendChild(a); a.click(); document.body.removeChild(a);
  setTimeout(() => URL.revokeObjectURL(url), 2000);
}

/** Hex SHA-256 of bytes / a Blob (WebCrypto). */
export async function sha256Hex(data) {
  const buf = typeof Blob !== 'undefined' && data instanceof Blob ? await data.arrayBuffer() : data;
  const h = new Uint8Array(await crypto.subtle.digest('SHA-256', buf));
  let s = '';
  for (const x of h) s += x.toString(16).padStart(2, '0');
  return s;
}

/** 1536 -> "1.5 KB". */
export function formatBytes(n) {
  if (!Number.isFinite(n)) return '';
  if (n < 1024) return `${n.toLocaleString('en-US')} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  if (n < 1024 * 1024 * 1024) return `${(n / 1024 / 1024).toFixed(2)} MB`;
  return `${(n / 1024 / 1024 / 1024).toFixed(2)} GB`;
}

/** Byte length of text (UTF-8) or bytes. */
export function byteLength(v) {
  if (v == null) return 0;
  if (typeof v === 'string') return new TextEncoder().encode(v).length;
  if (v.byteLength != null) return v.byteLength;
  if (v.size != null) return v.size;
  return 0;
}
