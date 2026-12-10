/**
 * OneNote (.one / .onetoc2) triage, MS-ONESTORE.
 *
 * detectOneNote(bytes) -> 'one' | 'onetoc2' | 'fsshttpb' | null   (by the file-format GUID at offset 0)
 * analyzeOneNote(bytes) -> { format, header, embedded: [{ index, offset, size, declaredSize, data, hashes, magic, footerOk }],
 *                            strings: { urls[], fileNames[], text[] }, findings[], warnings[] }
 *
 * Embedded files are carved from FileDataStoreObject structures:
 *   guidHeader {BDE316E7-2665-4511-A4C4-8D4D0B7A9EAC}, cbLength u64, unused u32, reserved u64,
 *   FileData[cbLength], padding to 8 bytes, guidFooter {71FBA722-0F79-4A0B-BB13-899256426B24}.
 */

import { u32, utf16le, hashes, sniffMagic } from './officeUtils.js';

const GUID_ONE = [0xE4, 0x52, 0x5C, 0x7B, 0x8C, 0xD8, 0xA7, 0x4D, 0xAE, 0xB1, 0x53, 0x78, 0xD0, 0x29, 0x96, 0xD3];
const GUID_ONETOC2 = [0xA1, 0x2F, 0xFF, 0x43, 0xD9, 0xEF, 0x76, 0x4C, 0x9E, 0xE2, 0x10, 0xEA, 0x57, 0x22, 0x76, 0x5F];
const GUID_FSSHTTPB = [0x2F, 0xE9, 0x8D, 0x63, 0xD4, 0xA6, 0xC1, 0x4B, 0x9A, 0x36, 0xB3, 0xFC, 0x25, 0x11, 0xA5, 0xB7];
export const GUID_FDSO_HEADER = [0xE7, 0x16, 0xE3, 0xBD, 0x65, 0x26, 0x11, 0x45, 0xA4, 0xC4, 0x8D, 0x4D, 0x0B, 0x7A, 0x9E, 0xAC];
export const GUID_FDSO_FOOTER = [0x22, 0xA7, 0xFB, 0x71, 0x79, 0x0F, 0x0B, 0x4A, 0xBB, 0x13, 0x89, 0x92, 0x56, 0x42, 0x6B, 0x24];

const eqAt = (b, o, g) => { if (o < 0 || o + g.length > b.length) return false; for (let i = 0; i < g.length; i++) if (b[o + i] !== g[i]) return false; return true; };

export function detectOneNote(b) {
  if (!b || b.length < 16) return null;
  if (eqAt(b, 0, GUID_ONE)) return 'one';
  if (eqAt(b, 0, GUID_ONETOC2)) return 'onetoc2';
  if (eqAt(b, 0, GUID_FSSHTTPB)) return 'fsshttpb';
  return null;
}

const EXEC_EXT = /\.(exe|dll|scr|com|pif|cpl|msi|hta|js|jse|vbs|vbe|wsf|wsh|ps1|bat|cmd|lnk|chm|iso|img|vhd|jar|reg|sct|url|inf)$/i;

function utf16Strings(b, minLen = 6) {
  const out = [];
  let cur = '', start = 0;
  for (let i = 0; i + 1 < b.length; i += 2) {
    const c = b[i] | (b[i + 1] << 8);
    if (c >= 0x20 && c < 0xD800 && c !== 0xFFFF) { if (!cur) start = i; cur += String.fromCharCode(c); }
    else { if (cur.length >= minLen) out.push({ offset: start, text: cur }); cur = ''; }
  }
  if (cur.length >= minLen) out.push({ offset: start, text: cur });
  return out;
}

export function analyzeOneNote(b) {
  const warnings = [];
  const res = { format: detectOneNote(b), embedded: [], findings: [], warnings, strings: { urls: [], fileNames: [], text: [] } };
  if (!res.format) warnings.push('OneNote file-format GUID not found at offset 0; carving anyway.');
  if (b.length >= 1024 && res.format && res.format !== 'fsshttpb') {
    res.header = { fileVersionGuid: Array.from(b.subarray(16, 32), (x) => x.toString(16).padStart(2, '0')).join(''), ffvLastCode: u32(b, 0x40 + 0x00) };
  }
  // carve FileDataStoreObjects
  let idx = 0;
  for (let i = 0; i + 36 <= b.length; i++) {
    if (b[i] !== 0xE7 || !eqAt(b, i, GUID_FDSO_HEADER)) continue;
    const lo = u32(b, i + 16), hi = u32(b, i + 20);
    const declared = hi * 4294967296 + lo;
    const dataOff = i + 36;
    let size = declared;
    let truncated = false;
    if (hi !== 0 || dataOff + declared > b.length) { size = Math.max(0, b.length - dataOff); truncated = true; warnings.push(`FileDataStoreObject at ${i}: declared length ${declared} runs past the end of the file; carved ${size} bytes.`); }
    const data = b.subarray(dataOff, dataOff + size);
    const footerAt = dataOff + Math.ceil(declared / 8) * 8;
    const footerOk = !truncated && eqAt(b, footerAt, GUID_FDSO_FOOTER);
    if (!truncated && !footerOk) warnings.push(`FileDataStoreObject at ${i}: footer GUID not found after the data (corrupt or crafted).`);
    res.embedded.push({ index: idx++, offset: i, dataOffset: dataOff, size: data.length, declaredSize: declared, footerOk, data, hashes: hashes(data), magic: sniffMagic(data) });
    i = dataOff + Math.max(0, size) - 1;
  }
  // cheap text evidence: UTF-16 strings outside the carved payloads
  const skip = res.embedded.map((e) => [e.dataOffset, e.dataOffset + e.size]);
  const inSkip = (o) => skip.some(([s, e]) => o >= s && o < e);
  const seen = new Set();
  for (const s of utf16Strings(b)) {
    if (inSkip(s.offset)) continue;
    const t = s.text;
    if (seen.has(t)) continue;
    seen.add(t);
    for (const m of t.matchAll(/\b(?:https?|ftp|file):\/\/[^\s"'<>]+/gi)) res.strings.urls.push(m[0]);
    if (/^[^\\/:*?"<>|]{1,200}\.[A-Za-z0-9]{1,5}$/.test(t.trim())) res.strings.fileNames.push(t.trim());
    else if (/[A-Za-z]{3,}/.test(t)) res.strings.text.push(t);
  }
  // findings
  for (const e of res.embedded) {
    const exe = /executable|shortcut|script|HTML|Compiled HTML/i.test(e.magic);
    res.findings.push({ severity: exe ? 'critical' : 'medium', title: `Embedded file #${e.index} (${e.magic})`, detail: `${e.size} bytes at offset ${e.dataOffset}, SHA-256 ${e.hashes.sha256}` });
  }
  const risky = res.strings.fileNames.filter((f) => EXEC_EXT.test(f));
  if (risky.length) res.findings.push({ severity: 'high', title: 'Executable or script file names referenced', detail: risky.join(', ') });
  if (res.strings.urls.length) res.findings.push({ severity: 'low', title: `${res.strings.urls.length} URL(s) in the notebook`, detail: res.strings.urls.join(' | ') });
  return res;
}
