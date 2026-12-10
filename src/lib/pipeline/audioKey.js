/** Fingerprint used to match a main-thread pre-decoded audio file (execution.js / mediaCarrier.js). */
export function audioKey(bytes) {
  let h = 2166136261 >>> 0;
  const step = Math.max(1, Math.floor(bytes.length / 4096));
  for (let i = 0; i < bytes.length; i += step) { h ^= bytes[i]; h = Math.imul(h, 16777619) >>> 0; }
  return `${bytes.length}:${h.toString(16)}`;
}
