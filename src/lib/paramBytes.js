// Parameter values that hold an attached file as bytes ({ kind: 'bytes',
// bytes: Uint8Array, name, mime }). They travel to the worker as structured
// data; in JSON (code view, exports) they become a data URL, and they are
// left out of session state and share links (too large, and not text).
export const isBytesParam = (v) => !!v && typeof v === 'object' && v.kind === 'bytes' && v.bytes instanceof Uint8Array;

/** JSON.stringify replacer: drop bytes attachments. */
export function dropBytesReplacer(_key, v) { return isBytesParam(v) ? undefined : v; }

/** JSON.stringify replacer for change signatures: name and size only. */
export function bytesSignatureReplacer(_key, v) { return isBytesParam(v) ? `bytes:${v.name || ''}:${v.bytes.length}` : v; }

/** A bytes attachment as the data URL text form used by recipe files. */
export function bytesParamToDataUrl(v) {
  const parts = [];
  for (let i = 0; i < v.bytes.length; i += 0x8000) parts.push(String.fromCharCode.apply(null, v.bytes.subarray(i, i + 0x8000)));
  const name = v.name ? `;name=${encodeURIComponent(v.name)}` : '';
  return `data:${v.mime || 'application/octet-stream'}${name};base64,${btoa(parts.join(''))}`;
}
