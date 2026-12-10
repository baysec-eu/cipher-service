export async function hashSha512(s) {
  const data = (s instanceof Uint8Array) ? s
    : (s instanceof ArrayBuffer) ? new Uint8Array(s)
    : new TextEncoder().encode(typeof s === 'string' ? s : String(s));
  const hashBuffer = await crypto.subtle.digest('SHA-512', data);
  return Array.from(new Uint8Array(hashBuffer))
    .map(b => b.toString(16).padStart(2, '0'))
    .join('');
}