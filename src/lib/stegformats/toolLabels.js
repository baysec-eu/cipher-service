/** Labels for known embedding formats: tool name plus descriptive phrase (pure). */
export const TOOL_INFO = [
  [/^OPENSTEGO header \(sequential/, 'Header-tagged LSB (sequential)', 'Format written by OpenStego', 'openstego'],
  [/^OPENSTEGO header \(random/, 'Header-tagged LSB (password-seeded order)', 'Format written by OpenStego (RandomLSB)', 'openstego-random'],
  [/^stegv3 header/, 'stegv3-tagged LSB', 'Format written by stegpy', null],
  [/^stegv3 encrypted/, 'stegv3-tagged LSB, encrypted', 'Format written by stegpy (PBKDF2 + Fernet)', 'stegpy'],
  [/^"N:" length-prefixed/, null, 'Format written by Stegano (lsb)', null],
  [/^4-byte length \+ AES-256-CBC/, null, 'Format written by cloacked-pixel', 'cloacked'],
  [/^sequential BGR plane fill, 16-bit/, 'Length-prefixed LSB (16-bit header)', 'Format written by LSBSteg (text mode)', null],
  [/^sequential BGR plane fill, 64-bit/, 'Length-prefixed LSB (64-bit header)', 'Format written by LSBSteg (binary mode)', null],
  [/^LSB with little-endian size tag/, null, 'Format written by stegolsb (LSBSteg in stego-lsb)', null],
  [/^red-channel length/, null, 'Format written by Stegano (red)', null],
  [/^0x116b signature/, null, 'Format written by SteganographyPNG', null],
  [/^EXIF ImageDescription/, null, 'Format written by Stegano (exif)', null],
];
// Real tool name first (what analysts know), the descriptive phrase second / as the tooltip.
export const toolInfo = (t) => {
  for (const [re, label, title, attack] of TOOL_INFO) if (re.test(t)) { const name = (/Format written by (.+)$/.exec(title) || [])[1] || ''; return { label: name ? `${name} - ${label || t}` : (label || t), title: label || t, attack }; }
  return { label: t, title: '', attack: null };
};

/**
 * Bit-field configuration titles use the library's zsteg-style word for the bit
 * order ("lsb" = the first extracted bit becomes the byte's MSB). Show the
 * common convention instead: the order bits are packed into each byte.
 */
export const cfgLabel = (t) => String(t).replace(/(^|,)(lsb|msb)(?=,|$)/g, (m, sep, o) => `${sep}${o === 'lsb' ? 'msb-first' : 'lsb-first'}`);

/** Owner decision: real product / scheme names are shown as they are (kept as a pass-through for callers). */
export const neutralText = (t) => String(t);
