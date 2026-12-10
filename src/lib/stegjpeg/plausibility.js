/**
 * Plausibility judgement for extracted payloads. Seeded and headerless schemes
 * (F5, OutGuess, classic JSteg, DCT-LSB) return bytes for ANY image and key, so
 * an extractor must decide whether the bytes look like a real payload before
 * presenting them.
 *
 * judgePayload(data, ctx) -> { status: 'recovered' | 'implausible' | 'none', reasons: [..], kind }
 *   ctx.proof    : scheme-level evidence string (header magic, CRC, ECC decode) - enough on its own
 *   ctx.declared : declared length; ctx.available : bytes actually obtained
 */

const MAGICS = [
  ['PNG image', [0x89, 0x50, 0x4e, 0x47]], ['JPEG image', [0xff, 0xd8, 0xff]], ['GIF image', [0x47, 0x49, 0x46, 0x38]],
  ['ZIP archive', [0x50, 0x4b, 0x03, 0x04]], ['PDF document', [0x25, 0x50, 0x44, 0x46]], ['gzip data', [0x1f, 0x8b, 0x08]],
  ['7z archive', [0x37, 0x7a, 0xbc, 0xaf, 0x27, 0x1c]], ['RAR archive', [0x52, 0x61, 0x72, 0x21, 0x1a, 0x07]],
  ['bzip2 data', [0x42, 0x5a, 0x68]], ['ELF executable', [0x7f, 0x45, 0x4c, 0x46]], ['Windows executable', [0x4d, 0x5a]],
  ['RIFF container', [0x52, 0x49, 0x46, 0x46]], ['Ogg stream', [0x4f, 0x67, 0x67, 0x53]], ['MP3 with ID3', [0x49, 0x44, 0x33]],
  ['BMP image', [0x42, 0x4d]], ['xz data', [0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00]], ['zstd data', [0x28, 0xb5, 0x2f, 0xfd]],
  ['PGP armour', [0x2d, 0x2d, 0x2d, 0x2d, 0x2d, 0x42, 0x45, 0x47, 0x49, 0x4e]], ['RTF document', [0x7b, 0x5c, 0x72, 0x74, 0x66]],
  ['SQLite database', [0x53, 0x51, 0x4c, 0x69, 0x74, 0x65]], ['WebAssembly', [0x00, 0x61, 0x73, 0x6d]],
];

export function detectMagic(b) {
  for (const [name, sig] of MAGICS) {
    if (b.length < sig.length + (sig.length <= 2 ? 6 : 0)) continue; // 2-byte magics need some body
    let ok = true; for (let i = 0; i < sig.length; i++) if (b[i] !== sig[i]) { ok = false; break; }
    if (ok) return name;
  }
  return null;
}

export function textRatio(b) {
  if (!b.length) return 0;
  let ok = 0;
  for (const c of b) if (c === 9 || c === 10 || c === 13 || (c >= 32 && c < 127)) ok++;
  return ok / b.length;
}

function utf8Valid(b) {
  try { new TextDecoder('utf-8', { fatal: true }).decode(b); return true; } catch { return false; }
}

export function entropyBits(b) {
  if (!b.length) return 0;
  const f = new Array(256).fill(0); for (const c of b) f[c]++;
  let h = 0; for (const n of f) if (n) { const p = n / b.length; h -= p * Math.log2(p); }
  return h;
}

/** Fraction of the data that is a single repeated byte (e.g. all zero). */
function dominantByte(b) { const f = new Array(256).fill(0); for (const c of b) f[c]++; return Math.max(...f) / b.length; }

export function judgePayload(data, ctx = {}) {
  const reasons = [];
  if (!data || data.length === 0) return { status: 'none', reasons: ['no bytes recovered'] };
  if (ctx.declared != null && ctx.available != null && ctx.available < ctx.declared) {
    return { status: 'implausible', reasons: [`declared length ${ctx.declared} bytes but only ${ctx.available} available in the image`] };
  }
  const magic = detectMagic(data);
  const tr = textRatio(data);
  const utf8 = tr < 0.9 && data.length >= 4 && utf8Valid(data) && /[\u0080-￿]/.test(new TextDecoder().decode(data));
  const ent = entropyBits(data);
  const dom = dominantByte(data);
  if (ctx.proof) reasons.push(ctx.proof);
  if (magic) reasons.push(`starts with a ${magic} signature`);
  if (tr >= 0.9 && data.length >= 4 && dom < 0.9) reasons.push(`${Math.round(tr * 100)}% printable text`);
  if (utf8) reasons.push('valid UTF-8 text');
  const kind = magic || (tr >= 0.9 ? 'text' : utf8 ? 'utf-8 text' : 'binary');
  if (reasons.length) return { status: 'recovered', reasons, kind, entropy: ent };
  const why = [];
  why.push(`no file signature, ${Math.round(tr * 100)}% printable, entropy ${ent.toFixed(2)} bits/byte`);
  if (dom >= 0.9) why.push('mostly one repeated byte');
  why.push('this is what a wrong key or an image without a payload produces (an encrypted payload also looks like this)');
  return { status: 'implausible', reasons: why, kind, entropy: ent };
}

/** Verdict line for reports. */
export function verdictLine(j) {
  if (j.status === 'recovered') return `Payload recovered (${j.reasons.join('; ')})`;
  if (j.status === 'implausible') return `Data present but implausible: ${j.reasons.join('; ')}`;
  return 'Nothing recoverable';
}
