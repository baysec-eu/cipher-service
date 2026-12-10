/**
 * Small helpers shared by the serialized-object viewers (javaSer, pickle,
 * phpSer, rubyMarshal). Pure JS, never throws.
 */

const HEX = Array.from({ length: 256 }, (_, i) => i.toString(16).padStart(2, '0'));

/** Hex encoding that stays fast on multi-megabyte inputs. */
export function fastHex(bytes) {
  const parts = [];
  const CH = 0x8000;
  for (let i = 0; i < bytes.length; i += CH) {
    const end = Math.min(bytes.length, i + CH);
    const a = new Array(end - i);
    for (let j = i; j < end; j++) a[j - i] = HEX[bytes[j]];
    parts.push(a.join(''));
  }
  return parts.join('');
}

export function latin1(b, start = 0, end = b.length) {
  let s = '';
  for (let i = start; i < end; i += 0x4000) s += String.fromCharCode.apply(null, b.subarray(i, Math.min(end, i + 0x4000)));
  return s;
}

/** True when >90 % of the range is printable ASCII / whitespace. */
export function printableRange(b, start = 0, end = b.length) {
  if (end <= start) return false;
  let p = 0;
  for (let i = start; i < end; i++) { const c = b[i]; if ((c >= 0x20 && c < 0x7f) || c === 9 || c === 10 || c === 13) p++; }
  return p / (end - start) > 0.9;
}

const LENIENT = new TextDecoder('utf-8', { fatal: false });
const STRICT = new TextDecoder('utf-8', { fatal: true });

export function utf8Lenient(b) {
  try { return LENIENT.decode(b); } catch { return latin1(b); }
}

/** UTF-8 decode, or null when the bytes are not valid UTF-8. ASCII fast path. */
export function utf8OrNull(b) {
  let ascii = true;
  for (let i = 0; i < b.length; i++) if (b[i] > 0x7f) { ascii = false; break; }
  if (ascii) return b.length < 0x4000 ? String.fromCharCode.apply(null, b) : latin1(b);
  try { return STRICT.decode(b); } catch { return null; }
}

const CONTAINER = /(map|array|object|message|group|struct|list|set|dict|document|indefinite|tag|grpc frame)/;
const STRINGY = /(fixstr|^str|text|string|utf8)/;
const FLOATY = /(float|double|half)/;

/** Text that looks written by a person or program: no control chars, mostly letters/digits/spaces. */
export function isWordy(v) {
  if (!v || v.length < 3 || /[\u0000-\u0008\u000e-\u001f\u007f-\u009f\ufffd]/.test(v)) return false;
  const good = (v.match(/[\p{L}\p{N}\s._:\/@-]/gu) || []).length;
  return good / v.length >= 0.7;
}

/**
 * Plausibility (0..1) of a schema-less decode, from the shape of its tree.
 * A lone scalar, strings that are not text, odd map keys, absurd floats or a flat run
 * of numbers are weak evidence; nested containers with text keys/values are strong.
 * opts.scalarScore: score when there is no container (default 0.25).
 */
export function treePlausibility(nodes, opts = {}) {
  let textualStrings = 0;
  let n = 0, containers = 0, depth = 0, strings = 0, textual = 0, badText = 0, weirdKeys = 0, keys = 0, floats = 0, absurd = 0;
  (function walk(list, d, inMap) {
    for (const x of list || []) {
      n++;
      if (n > 200000) return;
      if (d > depth) depth = d;
      const t = String(x.type || '');
      if (inMap) {
        keys++;
        if (/^"[\x20-\x7e]+"$/.test(x.key) || /^[A-Za-z_$][\w$.-]*$/.test(x.key)) textual++; // a text key is text evidence
        else if (!/^"/.test(x.key) && !/^-?\d+$/.test(x.key)) weirdKeys++;
      }
      if (CONTAINER.test(t) && x.children && x.children.length) containers++;
      if (STRINGY.test(t) && !/struct/.test(t)) {
        strings++;
        const v = String(x.value || '');
        if (isWordy(v)) { textual++; textualStrings++; }
        if (x.flag === 'medium' || x.flag === 'high') badText++;
      }
      if (FLOATY.test(t)) {
        floats++;
        const f = Number(x.value);
        if (!isFinite(f) || (f !== 0 && (Math.abs(f) > 1e15 || Math.abs(f) < 1e-12))) absurd++;
      }
      if (x.children) walk(x.children, d + 1, /map|dict|object/.test(t) && !/struct|message/.test(t));
    }
  })(nodes, 0, false);
  if (!containers) return opts.scalarScore != null ? opts.scalarScore : 0.25;
  let s = 0.55 + Math.min(depth, 3) * 0.1 + Math.min(containers, 5) * 0.02;
  if (strings) s *= 0.4 + 0.6 * Math.min(1, textualStrings / strings);
  if (badText) s = Math.min(s, 0.3);
  if (weirdKeys) s = Math.min(s, 0.35);
  // without any text the evidence must come from size: tiny all-number structures are what random bytes produce
  if (!textual && n < 16) s = Math.min(s, 0.45);
  if (absurd) s -= 0.3;
  if (n < 3) s = Math.min(s, 0.45);
  return Math.max(0, Math.min(1, Math.round(s * 100) / 100));
}
