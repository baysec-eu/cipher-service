// URL (percent) decode. Valid escapes are decoded; malformed ones ("%A", "%ZZ",
// or bytes that are not valid UTF-8) are kept as-is and reported with their
// position instead of failing the whole input with "URI malformed".
export function decodeUrl(s) {
  const text = String(s ?? '');
  try {
    return decodeURIComponent(text);
  } catch {
    // fall through to the tolerant decoder
  }
  let out = '';
  const problems = [];
  let i = 0;
  while (i < text.length) {
    if (text[i] !== '%') { out += text[i++]; continue; }
    // collect a run of well-formed %XX escapes
    const start = i;
    const bytes = [];
    while (i + 2 < text.length && text[i] === '%' && /^[0-9a-fA-F]{2}$/.test(text.slice(i + 1, i + 3))) {
      bytes.push(parseInt(text.slice(i + 1, i + 3), 16));
      i += 3;
    }
    if (bytes.length === 0) {
      problems.push(`"${text.slice(start, start + 3)}" at position ${start + 1}`);
      out += '%';
      i = start + 1;
      continue;
    }
    // decode the run as UTF-8; on failure decode the valid prefix sequences only
    try {
      out += new TextDecoder('utf-8', { fatal: true }).decode(new Uint8Array(bytes));
    } catch {
      let j = 0;
      while (j < bytes.length) {
        const b = bytes[j];
        const len = b < 0x80 ? 1 : (b >> 5) === 6 ? 2 : (b >> 4) === 14 ? 3 : (b >> 3) === 30 ? 4 : 0;
        let ok = false;
        if (len && j + len <= bytes.length) {
          try { out += new TextDecoder('utf-8', { fatal: true }).decode(new Uint8Array(bytes.slice(j, j + len))); ok = true; } catch { ok = false; }
        }
        if (ok) { j += len; continue; }
        const pos = start + j * 3;
        problems.push(`"${text.slice(pos, pos + 3)}" at position ${pos + 1} (not valid UTF-8)`);
        out += text.slice(pos, pos + 3);
        j++;
      }
    }
  }
  if (!problems.length) return out;
  const shown = problems.join(', ');
  return `${out}\n[note: ${problems.length} malformed escape(s) kept as-is: ${shown}]`;
}
