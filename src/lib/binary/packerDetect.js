/**
 * Structural packer detection for PE files.
 *
 * Section names are trivially renamed (by packers to hide, and by anyone to
 * imitate), so they are weak evidence only. The verdict rests on structure:
 *   - a known packer stub at the entry point (signatures verified on samples
 *     packed locally with UPX 5.x, every method, 32/64-bit, EXE and DLL),
 *   - a code section that is empty on disk and only filled at run time,
 *   - a compressed / encrypted entry-point section (entropy),
 *   - most of the image being high-entropy,
 *   - the entry point in a writable section, in the last section or outside
 *     every section,
 *   - an import table reduced to a loader stub (one function per library, or
 *     only LoadLibrary / GetProcAddress),
 *   - packer marker strings in the headers.
 * .NET (managed) images always have a one-function import table, so the import
 * shape is never used for them and no native packing verdict is derived from it.
 */

// Byte signatures at the entry point. null = wildcard byte.
const P = (s) => s.split(' ').map((x) => (x === '??' ? null : parseInt(x, 16)));
export const EP_SIGNATURES = [
  { name: 'UPX', variant: 'x64 DLL stub', bytes: P('48 89 4c 24 08 48 89 54 24 10 4c 89 44 24 18 80 fa 01 0f 85 ?? ?? ?? ?? 53 56 57 55 48 8d 35 ?? ?? ?? ?? 48 8d be ?? ?? ?? ?? 57') },
  { name: 'UPX', variant: 'x64 EXE stub', bytes: P('53 56 57 55 48 8d 35 ?? ?? ?? ?? 48 8d be ?? ?? ?? ?? 57') },
  { name: 'UPX', variant: 'x86 DLL stub', bytes: P('80 7c 24 08 01 0f 85 ?? ?? ?? ?? 60 be ?? ?? ?? ?? 8d be ?? ?? ?? ?? 57') },
  { name: 'UPX', variant: 'x86 EXE stub', bytes: P('60 be ?? ?? ?? ?? 8d be ?? ?? ?? ?? 57') }
];

export const PACKER_SECTION_NAMES = {
  upx0: 'UPX', upx1: 'UPX', upx2: 'UPX', upx3: 'UPX', 'upx!': 'UPX',
  '.aspack': 'ASPack', '.adata': 'ASPack', '.asdata': 'ASPack',
  '.pec': 'PECompact', '.pec1': 'PECompact', '.pec2': 'PECompact', pec1: 'PECompact', pec2: 'PECompact', pecompact2: 'PECompact',
  '.mpress1': 'MPRESS', '.mpress2': 'MPRESS',
  '.themida': 'Themida / WinLicense', '.winlice': 'Themida / WinLicense',
  '.vmp0': 'VMProtect', '.vmp1': 'VMProtect', '.vmp2': 'VMProtect',
  '.enigma1': 'Enigma Protector', '.enigma2': 'Enigma Protector',
  '.petite': 'Petite', petite: 'Petite', 'fsg!': 'FSG', '.fsg': 'FSG', mew: 'MEW', '.mew': 'MEW', kkrunchy: 'kkrunchy',
  '.nsp0': 'NsPack', '.nsp1': 'NsPack', '.nsp2': 'NsPack', nsp0: 'NsPack', nsp1: 'NsPack', nsp2: 'NsPack',
  '.obsidium': 'Obsidium', '.y0da': "yoda's Crypter", '.yp': "yoda's Protector", '.rlpack': 'RLPack', '.packed': 'RLPack'
};

function matchAt(bytes, off, sig) {
  if (off < 0 || off + sig.length > bytes.length) return false;
  for (let i = 0; i < sig.length; i++) if (sig[i] !== null && bytes[off + i] !== sig[i]) return false;
  return true;
}

function findAscii(bytes, text, from = 0, to = bytes.length) {
  const c0 = text.charCodeAt(0);
  const end = Math.min(to, bytes.length) - text.length;
  for (let i = bytes.indexOf(c0, from); i >= 0 && i <= end; i = bytes.indexOf(c0, i + 1)) {
    let ok = true;
    for (let k = 1; k < text.length; k++) if (bytes[i + k] !== text.charCodeAt(k)) { ok = false; break; }
    if (ok) return i;
  }
  return -1;
}

const LOADER_APIS = new Set(['loadlibrarya', 'loadlibraryw', 'loadlibraryexa', 'loadlibraryexw', 'getprocaddress', 'virtualprotect', 'virtualalloc', 'virtualfree', 'exitprocess', 'getmodulehandlea', 'getmodulehandlew']);

/**
 * -> { packed: bool, result, confidence, family, score, evidence: [{ text, weight, offset? }],
 *      nameHints: [{ name, family, offset }], stub: { name, variant, offset } | null, dotnet }
 */
export function analyzePEPacking(bytes, pe) {
  const ev = [];
  const add = (weight, text, offset) => ev.push(offset === undefined ? { weight, text } : { weight, text, offset });
  const secs = pe.sections || [];
  const ep = pe.entryPoint >>> 0;
  const isDll = (pe.characteristics & 0x2000) !== 0;
  const epIdx = secs.findIndex((s) => ep >= s.virtualAddress && ep < s.virtualAddress + Math.max(s.virtualSize, s.rawSize));
  const epSec = epIdx >= 0 ? secs[epIdx] : null;
  let epOff = -1;
  if (epSec && ep - epSec.virtualAddress < epSec.rawSize) epOff = epSec.rawPointer + (ep - epSec.virtualAddress);
  else if (!epSec && ep && ep < (pe.sizeOfHeaders || 0)) epOff = ep;

  // 1. stub signature at the entry point
  let stub = null;
  if (epOff >= 0) for (const s of EP_SIGNATURES) if (matchAt(bytes, epOff, s.bytes)) { stub = { name: s.name, variant: s.variant, offset: epOff }; break; }
  if (stub) add(4, `${stub.name} ${stub.variant} at the entry point (file offset 0x${epOff.toString(16)})`, epOff);

  // 2. code section empty on disk, filled at run time
  for (const s of secs) {
    const exec = (s.characteristics & 0x20000000) !== 0;
    if (exec && s.virtualSize >= 0x1000 && (s.rawSize === 0 || (s.virtualSize > s.rawSize * 16 && s.virtualSize - s.rawSize >= 0x10000))) {
      add(2, `executable section "${s.name}" has ${s.rawSize} bytes on disk but ${s.virtualSize} in memory (code written at run time)`, s.rawPointer);
      break;
    }
  }
  // 3. compressed / encrypted entry-point section
  if (epSec && (epSec.characteristics & 0x20000000) && epSec.rawSize >= 2048 && epSec.entropy >= 7.2 && !pe.isDotNet) {
    add(2, `entry-point section "${epSec.name}" has entropy ${epSec.entropy.toFixed(2)} bits/byte (compressed or encrypted code)`, epSec.rawPointer);
  }
  // 4. most of the image is high-entropy (resources excluded: images and archives are compressed by design)
  if (!pe.isDotNet) {
    let total = 0, high = 0;
    for (const s of secs) {
      if (!s.rawSize || /^\.rsrc/i.test(s.name || '')) continue;
      total += s.rawSize;
      if (s.entropy >= 7.2) high += s.rawSize;
    }
    if (total >= 4096 && high / total >= 0.6) add(1, `${Math.round(100 * high / total)}% of the section bytes (resources excluded) have entropy of 7.2 or more`);
  }
  // 5-7. entry point placement
  if (epSec && (epSec.characteristics & 0x80000000) && (epSec.characteristics & 0x20000000)) add(1, `entry point is in a writable and executable section ("${epSec.name}")`);
  if (epSec && secs.length > 2 && epIdx === secs.length - 1 && !/^\.?text/i.test(epSec.name || '')) add(1, `entry point is in the last section ("${epSec.name}")`);
  if (!epSec && ep && !(isDll && ep === 0)) add(1, epOff >= 0 ? 'entry point lies inside the PE headers' : 'entry point is outside every section');
  // 8. import table shape (native code only)
  const funcs = [];
  for (const i of pe.imports || []) for (const f of i.funcs) funcs.push((f.name || '').toLowerCase());
  const nDll = (pe.imports || []).length;
  if (!pe.isDotNet) {
    if (nDll >= 2 && funcs.length <= nDll + 3 && funcs.length <= 40) add(1, `import table keeps about one function per library (${funcs.length} functions from ${nDll} libraries); the real imports are resolved at run time`);
    else if (funcs.length > 0 && funcs.length <= 6 && funcs.every((f) => LOADER_APIS.has(f))) add(1, `import table holds only loader functions (${funcs.join(', ')})`);
    else if (funcs.length === 0 && !(isDll && ep === 0) && !pe.importError) add(1, 'no imports at all (APIs resolved by the code itself)');
  }
  // 9. marker strings in the headers / the UPX info string
  const firstRaw = secs.filter((s) => s.rawSize && s.rawPointer).reduce((m, s) => Math.min(m, s.rawPointer), Math.min(bytes.length, 0x1000));
  let familyFromMarker = null;
  const upxMagic = findAscii(bytes, 'UPX!', 0, firstRaw);
  if (upxMagic >= 0) { add(1, `"UPX!" pack header in the PE headers (offset 0x${upxMagic.toString(16)})`, upxMagic); familyFromMarker = 'UPX'; }
  const upxInfo = findAscii(bytes, '$Info: This file is packed with the UPX');
  if (upxInfo >= 0) { add(1, `UPX info string at offset 0x${upxInfo.toString(16)}`, upxInfo); familyFromMarker = 'UPX'; }

  // weak: section names
  const nameHints = [];
  for (const s of secs) {
    const fam = PACKER_SECTION_NAMES[(s.name || '').trim().toLowerCase()];
    if (fam) nameHints.push({ name: s.name, family: fam, offset: s.rawPointer });
  }

  const score = ev.reduce((a, e) => a + e.weight, 0);
  const strong = ev.some((e) => e.weight >= 2);
  let packed = false, confidence = null, family = null, result;
  if (stub) { packed = true; confidence = 'high'; family = stub.name; }
  else if (score >= 4 && strong) { packed = true; confidence = score >= 5 ? 'high' : 'medium'; }
  else if (score >= 2 && strong) { packed = true; confidence = 'low'; }
  if (packed && !family) {
    const hinted = [...new Set(nameHints.map((h) => h.family))];
    family = familyFromMarker || (hinted.length === 1 ? hinted[0] : null);
  }
  if (packed) result = family ? `${family}${stub ? '' : ' (family from ' + (familyFromMarker ? 'marker strings' : 'section names') + ')'}` : 'Unknown packer / protector';
  else result = 'not packed';
  return { packed, result, confidence, family, score, evidence: ev, nameHints, stub, dotnet: !!pe.isDotNet };
}
