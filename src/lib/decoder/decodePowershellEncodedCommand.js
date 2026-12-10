import pako from 'pako';

function b64ToBytes(b64) {
  const bin = atob(b64);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  return bytes;
}

function mostlyText(str) {
  if (!str) return false;
  let ok = 0;
  for (let i = 0; i < str.length; i++) {
    const c = str.charCodeAt(i);
    if (c === 9 || c === 10 || c === 13 || (c >= 32 && c !== 0xfffd)) ok++;
  }
  return ok / str.length >= 0.9;
}

// Bytes of a nested Base64 blob -> { label, text } or null.
function unwrapBytes(ibytes, explicit) {
  let out = null, how = '';
  if (ibytes.length > 2 && ibytes[0] === 0x1f && ibytes[1] === 0x8b) {
    try { out = pako.ungzip(ibytes); how = 'gzip'; } catch { out = null; }
  } else {
    try { out = pako.inflateRaw(ibytes); how = 'deflate'; }
    catch { try { out = pako.inflate(ibytes); how = 'zlib'; } catch { out = null; } }
  }
  if (out && out.length) {
    const t = new TextDecoder('utf-8').decode(out);
    if (mostlyText(t)) return { label: `FromBase64String + ${how}`, text: t };
  }
  if (explicit) { // plain Base64 text (no compression)
    const looks16 = ibytes.length >= 4 && ibytes.length % 2 === 0 && ibytes[1] === 0 && ibytes[3] === 0;
    const t = new TextDecoder(looks16 ? 'utf-16le' : 'utf-8').decode(ibytes);
    if (mostlyText(t)) return { label: `FromBase64String (${looks16 ? 'UTF-16LE' : 'UTF-8'})`, text: t };
  }
  return null;
}

const MAX_LAYERS = 8;

// Decode a PowerShell -EncodedCommand / -enc payload:
//   base64 -> UTF-16LE text, with best-effort unwrapping of nested
//   FromBase64String / gzip / deflate stagers. With more than one layer every
//   layer is shown in order under a header, innermost last; a single layer is
//   returned as is.
export function decodePowershellEncodedCommand(input, autoUnwrap = true) {
  if (!input) return '';

  // Isolate the base64 token (tolerate a leading "powershell ... -enc " prefix
  // and surrounding whitespace / newlines).
  let s = String(input).trim();
  const m = s.match(/-e(?:nc|ncodedcommand)?\s+(.+)$/is);
  if (m) s = m[1];
  s = s.replace(/[^A-Za-z0-9+/=]/g, '');
  if (!s) return String(input);

  let text;
  try {
    text = new TextDecoder('utf-16le').decode(b64ToBytes(s));
  } catch {
    return String(input); // never throw on malformed input
  }

  const layers = [{ label: 'EncodedCommand (UTF-16LE)', text }];
  if (autoUnwrap) {
    for (let i = 0; i < MAX_LAYERS; i++) {
      const cur = layers[layers.length - 1].text;
      // Look for an inner base64 blob, preferring an explicit FromBase64String().
      const ex = cur.match(/FromBase64String\(\s*['"]([A-Za-z0-9+/=\s]+)['"]/i);
      const gen = ex ? null : cur.match(/['"]([A-Za-z0-9+/=]{40,})['"]/);
      const blob = ex ? ex[1] : gen ? gen[1] : null;
      if (!blob) break;
      let next = null;
      try { next = unwrapBytes(b64ToBytes(blob.replace(/\s+/g, '')), !!ex); } catch { next = null; }
      if (!next || next.text === cur) break;
      layers.push(next);
    }
  }

  if (layers.length === 1) return layers[0].text;
  return layers.map((l, i) => `--- layer ${i + 1}: ${l.label} ---\n${l.text}`).join('\n\n');
}
