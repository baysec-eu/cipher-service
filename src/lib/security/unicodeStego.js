// Invisible-Unicode / text-steganography codecs.
//
// These techniques hide data inside text that renders invisibly (or as a
// single innocent glyph). They are relevant to malware delivery (GlassWorm
// hid JavaScript in variation selectors in VS Code extensions, Oct 2025;
// os-info-checker-es6 used the Variation Selectors Supplement) and to LLM
// prompt-injection (ASCII smuggling via the Unicode Tags block, MITRE
// T1027.018). This module ships encoders AND decoders so defenders can both
// reproduce and strip the payloads, plus one-way detectors for bidi-control
// (Trojan Source, CVE-2021-42574) and homoglyph/confusable spoofing.
//
// Browser-safe: relies only on TextEncoder/TextDecoder/String.fromCodePoint.

// ---------------------------------------------------------------------------
// Variation-Selector smuggling (GlassWorm-style)
// Mapping confirmed against Paul Butler, "Smuggling arbitrary data through an
// emoji" (paulbutler.org, 2025-02-08):
//   byte 0..15   -> U+FE00 + byte            (Variation Selectors block)
//   byte 16..255 -> U+E0100 + (byte - 16)    (Variation Selectors Supplement)
// 16 + 240 = 256 codepoints, one per possible byte value.
// ---------------------------------------------------------------------------
const VS1_START = 0xfe00, VS1_END = 0xfe0f;       // 16 selectors
const VS2_START = 0xe0100, VS2_END = 0xe01ef;      // 240 selectors
const DEFAULT_BASE_CHAR = '\u{1F60A}';             // 😊

function byteToVariationSelector(byte) {
  return byte < 16
    ? String.fromCodePoint(VS1_START + byte)
    : String.fromCodePoint(VS2_START + (byte - 16));
}

function variationSelectorToByte(cp) {
  if (cp >= VS1_START && cp <= VS1_END) return cp - VS1_START;
  if (cp >= VS2_START && cp <= VS2_END) return cp - VS2_START + 16;
  return null;
}

function isVariationSelector(cp) {
  return (cp >= VS1_START && cp <= VS1_END) || (cp >= VS2_START && cp <= VS2_END);
}

// Encode arbitrary text (UTF-8 bytes) into variation selectors attached to a
// visible base character. Output = baseChar + invisible selector run.
export function vsSmuggleEncode(input, baseChar) {
  const base = (baseChar !== undefined && baseChar !== null && String(baseChar).length > 0)
    ? String(baseChar)
    : DEFAULT_BASE_CHAR;
  const bytes = new TextEncoder().encode(String(input ?? ''));
  let out = base;
  for (const b of bytes) out += byteToVariationSelector(b);
  return out;
}

// Decode: reverse the mapping across ALL variation-selector codepoints in the
// string, ignoring the base char and any other visible text.
export function vsSmuggleDecode(input) {
  const s = String(input ?? '');
  const bytes = [];
  for (const ch of s) {
    const cp = ch.codePointAt(0);
    if (isVariationSelector(cp)) bytes.push(variationSelectorToByte(cp));
  }
  return new TextDecoder().decode(new Uint8Array(bytes));
}

// ---------------------------------------------------------------------------
// Unicode Tags block smuggling (ASCII smuggling, MITRE T1027.018)
//   ASCII codepoint c (0..127) -> U+E0000 + c
//   decode: cp in U+E0000..U+E007F -> cp - 0xE0000
// This is the LLM prompt-injection technique: the tag characters are invisible
// to a human reader but are passed to the model as literal ASCII.
// ---------------------------------------------------------------------------
const TAG_START = 0xe0000, TAG_END = 0xe007f;

export function unicodeTagsEncode(input) {
  const s = String(input ?? '');
  let out = '';
  for (const ch of s) {
    const cp = ch.codePointAt(0);
    if (cp > 0x7f) {
      throw new Error(
        `Unicode Tags smuggling supports ASCII only (0-127); got U+${cp.toString(16).toUpperCase()}. ` +
        `Use the Variation-Selector or Zero-Width codec for arbitrary bytes.`
      );
    }
    out += String.fromCodePoint(TAG_START + cp);
  }
  return out;
}

export function unicodeTagsDecode(input) {
  const s = String(input ?? '');
  let out = '';
  for (const ch of s) {
    const cp = ch.codePointAt(0);
    if (cp >= TAG_START && cp <= TAG_END) out += String.fromCharCode(cp - TAG_START);
  }
  return out;
}

// ---------------------------------------------------------------------------
// Zero-width binary
//   ZWSP  U+200B -> bit 0
//   ZWNJ  U+200C -> bit 1
//   ZWJ   U+200D -> byte boundary marker
// Each byte is emitted MSB-first as 8 ZWSP/ZWNJ chars followed by a ZWJ
// boundary. Binary-safe. An optional visible cover string is prepended.
// ---------------------------------------------------------------------------
const ZW_0 = '​';   // ZERO WIDTH SPACE
const ZW_1 = '‌';   // ZERO WIDTH NON-JOINER
const ZW_SEP = '‍'; // ZERO WIDTH JOINER (boundary)

export function zeroWidthEncode(input, cover) {
  const bytes = new TextEncoder().encode(String(input ?? ''));
  let zw = '';
  for (const b of bytes) {
    for (let i = 7; i >= 0; i--) zw += ((b >> i) & 1) ? ZW_1 : ZW_0;
    zw += ZW_SEP;
  }
  const prefix = (cover !== undefined && cover !== null) ? String(cover) : '';
  return prefix + zw;
}

export function zeroWidthDecode(input) {
  const s = String(input ?? '');
  // Keep only the codec's zero-width characters; drop cover text and anything else.
  let filtered = '';
  for (const ch of s) {
    if (ch === ZW_0 || ch === ZW_1 || ch === ZW_SEP) filtered += ch;
  }
  const groups = filtered.split(ZW_SEP).filter((g) => g.length > 0);
  const bytes = [];
  for (const g of groups) {
    if (g.length !== 8) {
      throw new Error(`Zero-width decode: malformed byte group of ${g.length} bit(s) (expected 8).`);
    }
    let b = 0;
    for (const ch of g) b = (b << 1) | (ch === ZW_1 ? 1 : 0);
    bytes.push(b);
  }
  return new TextDecoder().decode(new Uint8Array(bytes));
}

// ---------------------------------------------------------------------------
// Trojan Source / bidi control detector (CVE-2021-42574). One-way.
// ---------------------------------------------------------------------------
const BIDI_CONTROLS = {
  0x202a: 'LRE (Left-to-Right Embedding)',
  0x202b: 'RLE (Right-to-Left Embedding)',
  0x202c: 'PDF (Pop Directional Formatting)',
  0x202d: 'LRO (Left-to-Right Override)',
  0x202e: 'RLO (Right-to-Left Override)',
  0x2066: 'LRI (Left-to-Right Isolate)',
  0x2067: 'RLI (Right-to-Left Isolate)',
  0x2068: 'FSI (First Strong Isolate)',
  0x2069: 'PDI (Pop Directional Isolate)',
};

export function bidiTrojanDetect(input) {
  const s = String(input ?? '');
  const hits = [];
  let idx = 0;
  for (const ch of s) {
    const cp = ch.codePointAt(0);
    if (BIDI_CONTROLS[cp]) hits.push({ index: idx, cp, name: BIDI_CONTROLS[cp] });
    idx += ch.length;
  }
  if (hits.length === 0) {
    return 'No bidirectional control characters found. (Trojan Source / CVE-2021-42574 clean)';
  }
  const lines = hits.map(
    (h) => `  position ${h.index}: U+${h.cp.toString(16).toUpperCase().padStart(4, '0')} ${h.name}`
  );
  return (
    `WARNING: ${hits.length} bidirectional control character(s) detected (Trojan Source, CVE-2021-42574):\n` +
    lines.join('\n') +
    '\n\nThese characters can reorder how source is displayed versus how it is compiled/executed. ' +
    'Review and strip before trusting this text.'
  );
}

// ---------------------------------------------------------------------------
// Homoglyph / confusables detector. One-way, with optional ASCII skeleton.
// Compact built-in map of the common Latin/Cyrillic/Greek ASCII lookalikes
// (not the full Unicode confusables.txt).
// ---------------------------------------------------------------------------
const CONFUSABLES = {
  // Cyrillic lowercase
  'а': 'a', 'е': 'e', 'о': 'o', 'р': 'p', 'с': 'c',
  'у': 'y', 'х': 'x', 'ѕ': 's', 'і': 'i', 'ј': 'j',
  'һ': 'h', 'ԁ': 'd',
  // Cyrillic uppercase
  'А': 'A', 'В': 'B', 'Е': 'E', 'К': 'K', 'М': 'M',
  'Н': 'H', 'О': 'O', 'Р': 'P', 'С': 'C', 'Т': 'T',
  'У': 'Y', 'Х': 'X', 'І': 'I', 'Ј': 'J', 'Ѕ': 'S',
  // Greek uppercase
  'Α': 'A', 'Β': 'B', 'Ε': 'E', 'Ζ': 'Z', 'Η': 'H',
  'Ι': 'I', 'Κ': 'K', 'Μ': 'M', 'Ν': 'N', 'Ο': 'O',
  'Ρ': 'P', 'Τ': 'T', 'Υ': 'Y', 'Χ': 'X',
  // Greek lowercase
  'ο': 'o', 'ν': 'v', 'α': 'a', 'ρ': 'p', 'τ': 't',
  'ι': 'i', 'κ': 'k', 'υ': 'u',
};

export function confusablesDetect(input, confusablesOutput) {
  const s = String(input ?? '');
  const mode = (confusablesOutput !== undefined && confusablesOutput !== null && String(confusablesOutput).length > 0)
    ? String(confusablesOutput)
    : 'report';
  const hits = [];
  let skeleton = '';
  let idx = 0;
  for (const ch of s) {
    const cp = ch.codePointAt(0);
    if (cp > 0x7f && CONFUSABLES[ch]) {
      hits.push({ index: idx, ch, cp, ascii: CONFUSABLES[ch] });
      skeleton += CONFUSABLES[ch];
    } else {
      skeleton += ch;
    }
    idx += ch.length;
  }
  if (mode === 'skeleton') return skeleton;
  if (hits.length === 0) {
    return 'No homoglyph / confusable characters found. (ASCII-lookalikes are all genuine ASCII)';
  }
  const lines = hits.map(
    (h) =>
      `  position ${h.index}: '${h.ch}' U+${h.cp.toString(16).toUpperCase().padStart(4, '0')} looks like ASCII '${h.ascii}'`
  );
  return (
    `WARNING: ${hits.length} confusable (homoglyph) character(s) detected:\n` +
    lines.join('\n') +
    `\n\nASCII skeleton: ${skeleton}`
  );
}

// ---------------------------------------------------------------------------
// Auto-detect: flag which invisible-Unicode / text-stego artifacts a string
// contains and route to the matching decoder. One-way (suggestions only).
// ---------------------------------------------------------------------------
/**
 * Counts of invisible / spoofing characters by technique (the classification
 * unicodeStegoDetect reports): { vs, tag, zw, bidi, conf }. Also used by the
 * Identify engine.
 */
export function invisibleUnicodeCounts(input) {
  const s = String(input ?? '');
  let vs = 0, tag = 0, zw = 0, bidi = 0, conf = 0;
  for (const ch of s) {
    const cp = ch.codePointAt(0);
    if (cp < 0x80) continue;
    if (isVariationSelector(cp)) vs++;
    else if (cp >= TAG_START && cp <= TAG_END) tag++;
    else if (ch === ZW_0 || ch === ZW_1 || ch === ZW_SEP || cp === 0x2060 || cp === 0xfeff) zw++;
    else if (BIDI_CONTROLS[cp]) bidi++;
    else if (CONFUSABLES[ch]) conf++;
  }
  return { vs, tag, zw, bidi, conf };
}

export function unicodeStegoDetect(input) {
  const { vs, tag, zw, bidi, conf } = invisibleUnicodeCounts(input);
  const findings = [];
  if (vs) findings.push(`- ${vs} variation-selector char(s): hidden bytes (GlassWorm-style). Decode with: vs_smuggle_decode`);
  if (tag) findings.push(`- ${tag} Unicode Tag char(s) (U+E0000..E007F): ASCII smuggling / LLM prompt injection (MITRE T1027.018). Decode with: unicode_tags_decode`);
  if (zw) findings.push(`- ${zw} zero-width char(s): zero-width binary payload. Decode with: zero_width_decode`);
  if (bidi) findings.push(`- ${bidi} bidirectional control char(s): Trojan Source (CVE-2021-42574). Inspect with: bidi_trojan_detect`);
  if (conf) findings.push(`- ${conf} homoglyph/confusable char(s): visual spoofing. Inspect with: confusables_detect`);
  if (findings.length === 0) return 'No invisible-Unicode or text-steganography artifacts detected.';
  return 'Invisible-Unicode / text-steganography artifacts detected:\n' + findings.join('\n');
}

export default {
  vsSmuggleEncode,
  vsSmuggleDecode,
  unicodeTagsEncode,
  unicodeTagsDecode,
  zeroWidthEncode,
  zeroWidthDecode,
  bidiTrojanDetect,
  confusablesDetect,
  unicodeStegoDetect,
};
