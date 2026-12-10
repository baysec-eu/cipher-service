/**
 * Compound File Binary (OLE2 / "structured storage") reader, MS-CFB.
 *
 * parseCFB(bytes) -> {
 *   ok, error?, header, sectorSize, miniSectorSize, entries[], root, warnings[],
 *   streams[], storages[]  (convenience filters over entries)
 * }
 * Each entry: { id, name, path, type ('root'|'storage'|'stream'|'unknown'),
 *   size, startSector, clsid, clsidName, created, modified, stateBits,
 *   parentId, childIds[], inMiniStream }
 * readStream(cfb, pathOrEntry) -> Uint8Array | null (warnings appended to cfb.warnings)
 *
 * Robust: every sector chain walk uses a visited set and a hard upper bound so a
 * cyclic or corrupt FAT terminates with a warning; directory tree walks do the
 * same. A broken file yields a partial result instead of an exception.
 *
 * Also: property set (SummaryInformation / DocumentSummaryInformation) parser,
 * MS-OLEPS.
 */

import { KNOWN_CLSIDS } from './clsids.js';

const FREESECT = 0xFFFFFFFF;
const ENDOFCHAIN = 0xFFFFFFFE;
const FATSECT = 0xFFFFFFFD;
const DIFSECT = 0xFFFFFFFC;
const MAXREGSECT = 0xFFFFFFFA;
const NOSTREAM = 0xFFFFFFFF;

export const CFB_SIGNATURE = [0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1];

const EXTRA_CLSIDS = {
  '00020D0B-0000-0000-C000-000000000046': 'Outlook Message (MailMessage)',
  '00020905-0000-0000-C000-000000000046': 'Microsoft Word Document (Word.Document)',
  '00000000-0000-0000-0000-000000000000': '',
};

export function isCFB(bytes) {
  if (!bytes || bytes.length < 512) return false;
  for (let i = 0; i < 8; i++) if (bytes[i] !== CFB_SIGNATURE[i]) return false;
  return true;
}

function u16(b, o) { return (o + 2 <= b.length) ? (b[o] | (b[o + 1] << 8)) : 0; }
function u32(b, o) { return (o + 4 <= b.length) ? ((b[o] | (b[o + 1] << 8) | (b[o + 2] << 16) | (b[o + 3] << 24)) >>> 0) : 0; }

export function clsidToString(b, o = 0) {
  if (!b || o + 16 > b.length) return '';
  const h = (v, n) => v.toString(16).toUpperCase().padStart(n, '0');
  const d1 = u32(b, o), d2 = u16(b, o + 4), d3 = u16(b, o + 6);
  let d4 = '', d5 = '';
  for (let i = 8; i < 10; i++) d4 += h(b[o + i], 2);
  for (let i = 10; i < 16; i++) d5 += h(b[o + i], 2);
  return `${h(d1, 8)}-${h(d2, 4)}-${h(d3, 4)}-${d4}-${d5}`;
}

export function clsidName(clsid) {
  if (!clsid) return '';
  const k = clsid.toUpperCase().replace(/[{}]/g, '');
  if (k in EXTRA_CLSIDS) return EXTRA_CLSIDS[k];
  return KNOWN_CLSIDS[k] || '';
}

/** FILETIME (100ns ticks since 1601-01-01) at offset -> ISO string or null. */
export function filetimeToIso(b, o) {
  const lo = u32(b, o), hi = u32(b, o + 4);
  if (lo === 0 && hi === 0) return null;
  const ticks = hi * 4294967296 + lo;
  const ms = ticks / 10000 - 11644473600000;
  if (!isFinite(ms) || ms < -62135596800000 || ms > 253402300799000) return null;
  try { return new Date(Math.round(ms)).toISOString().replace('.000Z', 'Z'); } catch { return null; }
}

/** FILETIME as a duration (property sets store edit time this way). */
function filetimeDuration(b, o) {
  const lo = u32(b, o), hi = u32(b, o + 4);
  const secs = Math.floor((hi * 4294967296 + lo) / 10000000);
  return secs;
}

function utf16z(b, o, nbytes) {
  let s = '';
  for (let i = 0; i + 1 < nbytes && o + i + 1 < b.length; i += 2) {
    const c = b[o + i] | (b[o + i + 1] << 8);
    if (c === 0) break;
    s += String.fromCharCode(c);
  }
  return s;
}

/** Printable form of a stream / storage name (control chars as \xNN). */
export function printableName(name) {
  let s = '';
  for (const ch of name) {
    const c = ch.charCodeAt(0);
    s += c < 0x20 ? '\\x' + c.toString(16).padStart(2, '0') : ch;
  }
  return s;
}

const TYPE_NAMES = { 0: 'unknown', 1: 'storage', 2: 'stream', 5: 'root' };

export function parseCFB(bytes) {
  const warnings = [];
  const res = { ok: false, warnings, entries: [], streams: [], storages: [], header: null };
  if (!bytes || bytes.length < 512) { res.error = 'File too small to be a Compound File (need at least 512 bytes).'; return res; }
  if (!isCFB(bytes)) { res.error = 'Not a Compound File Binary: signature D0 CF 11 E0 A1 B1 1A E1 not found.'; return res; }

  const minorVersion = u16(bytes, 0x18);
  const majorVersion = u16(bytes, 0x1A);
  const byteOrder = u16(bytes, 0x1C);
  let sectorShift = u16(bytes, 0x1E);
  let miniSectorShift = u16(bytes, 0x20);
  const numDirSectors = u32(bytes, 0x28);
  const numFatSectors = u32(bytes, 0x2C);
  const firstDirSector = u32(bytes, 0x30);
  const transactionSig = u32(bytes, 0x34);
  let miniStreamCutoff = u32(bytes, 0x38);
  const firstMiniFatSector = u32(bytes, 0x3C);
  const numMiniFatSectors = u32(bytes, 0x40);
  const firstDifatSector = u32(bytes, 0x44);
  const numDifatSectors = u32(bytes, 0x48);

  if (byteOrder !== 0xFFFE) warnings.push(`Unexpected byte order mark 0x${byteOrder.toString(16)} (expected 0xFFFE).`);
  if (majorVersion !== 3 && majorVersion !== 4) warnings.push(`Unusual major version ${majorVersion}.`);
  if (sectorShift !== 9 && sectorShift !== 12) {
    warnings.push(`Invalid sector shift ${sectorShift}; assuming ${majorVersion === 4 ? 12 : 9}.`);
    sectorShift = majorVersion === 4 ? 12 : 9;
  }
  if (miniSectorShift !== 6) { warnings.push(`Unusual mini sector shift ${miniSectorShift}; assuming 6.`); miniSectorShift = 6; }
  if (miniStreamCutoff !== 4096) { warnings.push(`Unusual mini stream cutoff ${miniStreamCutoff}; using 4096.`); miniStreamCutoff = 4096; }

  const sectorSize = 1 << sectorShift;
  const miniSectorSize = 1 << miniSectorShift;
  const totalSectors = Math.max(0, Math.ceil((bytes.length - sectorSize) / sectorSize));
  // header always occupies 512 bytes; with 4096-byte sectors the rest of the first sector is padding
  const sectorOffset = (n) => (n + 1) * sectorSize;
  const sectorValid = (n) => n <= MAXREGSECT && sectorOffset(n) < bytes.length;

  res.header = {
    minorVersion, majorVersion, byteOrder, sectorShift, miniSectorShift, sectorSize, miniSectorSize,
    numDirSectors, numFatSectors, firstDirSector, transactionSig, miniStreamCutoff,
    firstMiniFatSector, numMiniFatSectors, firstDifatSector, numDifatSectors, totalSectors,
    fileSize: bytes.length,
  };
  res.sectorSize = sectorSize; res.miniSectorSize = miniSectorSize;

  // ---- DIFAT -> list of FAT sector numbers
  const fatSectors = [];
  for (let i = 0; i < 109; i++) {
    const s = u32(bytes, 0x4C + i * 4);
    if (s === FREESECT || s === ENDOFCHAIN) continue;
    fatSectors.push(s);
  }
  {
    let s = firstDifatSector, seen = new Set(), count = 0;
    const per = sectorSize / 4 - 1;
    while (s !== ENDOFCHAIN && s !== FREESECT) {
      if (!sectorValid(s)) { warnings.push(`DIFAT chain points outside the file (sector ${s}).`); break; }
      if (seen.has(s)) { warnings.push(`DIFAT chain is cyclic at sector ${s}; stopped.`); break; }
      seen.add(s); count++;
      if (count > totalSectors + 1) { warnings.push('DIFAT chain longer than the file; stopped.'); break; }
      const off = sectorOffset(s);
      for (let i = 0; i < per; i++) {
        const v = u32(bytes, off + i * 4);
        if (v === FREESECT || v === ENDOFCHAIN) continue;
        fatSectors.push(v);
      }
      s = u32(bytes, off + per * 4);
    }
    if (numDifatSectors && count !== numDifatSectors) warnings.push(`Header declares ${numDifatSectors} DIFAT sector(s) but ${count} were walked.`);
  }
  if (fatSectors.length !== numFatSectors) warnings.push(`Header declares ${numFatSectors} FAT sector(s) but DIFAT lists ${fatSectors.length}.`);

  // ---- FAT
  const per = sectorSize / 4;
  const fat = new Uint32Array(fatSectors.length * per).fill(FREESECT);
  fatSectors.forEach((fs, k) => {
    if (!sectorValid(fs)) { warnings.push(`FAT sector ${fs} lies outside the file; its entries are treated as free.`); return; }
    const off = sectorOffset(fs);
    for (let i = 0; i < per; i++) {
      if (off + i * 4 + 4 > bytes.length) break;
      fat[k * per + i] = u32(bytes, off + i * 4);
    }
  });
  res.fat = fat;

  const chainCache = new Map();
  // Follow a FAT chain; returns the list of sectors. Bounded and cycle-safe.
  function chain(start, table, limit, label) {
    const out = [];
    if (start === ENDOFCHAIN || start === FREESECT) return out;
    const seen = new Set();
    let s = start;
    while (s !== ENDOFCHAIN) {
      if (s > MAXREGSECT) { warnings.push(`${label}: chain hits special value 0x${s.toString(16)} at position ${out.length}.`); break; }
      if (s >= table.length) { warnings.push(`${label}: sector ${s} beyond the allocation table (${table.length} entries).`); break; }
      if (seen.has(s)) { warnings.push(`${label}: cyclic sector chain detected at sector ${s}; stopped.`); break; }
      if (out.length > limit) { warnings.push(`${label}: chain longer than possible (${limit}); stopped.`); break; }
      seen.add(s); out.push(s);
      s = table[s];
    }
    return out;
  }

  function readRegular(start, size, label) {
    const sectors = chain(start, fat, totalSectors + 1, label);
    const want = size == null ? sectors.length * sectorSize : size;
    const out = new Uint8Array(Math.min(want, sectors.length * sectorSize));
    let pos = 0;
    for (const s of sectors) {
      if (pos >= out.length) break;
      const off = sectorOffset(s);
      if (off >= bytes.length) { warnings.push(`${label}: sector ${s} lies beyond end of file.`); break; }
      const n = Math.min(sectorSize, out.length - pos, bytes.length - off);
      out.set(bytes.subarray(off, off + n), pos);
      pos += n;
      if (n < sectorSize && pos < out.length) { warnings.push(`${label}: truncated sector ${s}.`); break; }
    }
    if (size != null && pos < size) warnings.push(`${label}: stream is ${size} bytes but only ${pos} could be read.`);
    return pos < out.length ? out.subarray(0, pos) : out;
  }

  // ---- Directory
  const dirData = readRegular(firstDirSector, null, 'Directory');
  const nEntries = Math.floor(dirData.length / 128);
  const entries = [];
  for (let i = 0; i < nEntries; i++) {
    const o = i * 128;
    const nameLen = u16(dirData, o + 64);
    const type = dirData[o + 66];
    const e = {
      id: i,
      name: utf16z(dirData, o, Math.min(64, nameLen || 64)),
      type: TYPE_NAMES[type] || 'unknown',
      typeCode: type,
      color: dirData[o + 67] === 0 ? 'red' : 'black',
      left: u32(dirData, o + 68), right: u32(dirData, o + 72), child: u32(dirData, o + 76),
      clsid: clsidToString(dirData, o + 80),
      stateBits: u32(dirData, o + 96),
      created: filetimeToIso(dirData, o + 100),
      modified: filetimeToIso(dirData, o + 108),
      startSector: u32(dirData, o + 116),
      size: majorVersion === 3 ? u32(dirData, o + 120) : (u32(dirData, o + 120) + u32(dirData, o + 124) * 4294967296),
      parentId: null, childIds: [], path: '',
    };
    if (e.clsid === '00000000-0000-0000-0000-000000000000') e.clsid = '';
    e.clsidName = clsidName(e.clsid);
    if (nameLen > 64) warnings.push(`Directory entry ${i}: name length ${nameLen} exceeds 64 bytes.`);
    entries.push(e);
  }
  if (!entries.length || entries[0].typeCode !== 5) {
    warnings.push('Directory entry 0 is not a root storage; directory may be corrupt.');
    if (!entries.length) { res.error = 'Directory could not be read.'; return res; }
  }
  const root = entries[0];

  // ---- Tree walk (in-order over the red-black sibling tree), cycle safe
  const placed = new Set([0]);
  function collectSiblings(startId, parent) {
    const out = [];
    const stack = [];
    const seen = new Set();
    let cur = startId;
    let guard = 0;
    while ((cur !== NOSTREAM && cur < entries.length) || stack.length) {
      if (++guard > entries.length * 3 + 10) { warnings.push(`Directory tree under "${parent.name}" did not terminate; stopped.`); break; }
      while (cur !== NOSTREAM && cur < entries.length) {
        if (seen.has(cur)) { warnings.push(`Directory sibling tree cycle at entry ${cur}; stopped this branch.`); cur = NOSTREAM; break; }
        seen.add(cur); stack.push(cur);
        cur = entries[cur].left;
      }
      if (!stack.length) break;
      const id = stack.pop();
      out.push(id);
      cur = entries[id].right;
    }
    if (cur !== NOSTREAM && cur >= entries.length) warnings.push(`Directory pointer ${cur} beyond ${entries.length} entries.`);
    return out;
  }
  const queue = [[root, '']];
  while (queue.length) {
    const [parent, ppath] = queue.shift();
    if (parent.child === NOSTREAM) continue;
    if (parent.child >= entries.length) { warnings.push(`Child pointer of "${parent.name}" (${parent.child}) is out of range.`); continue; }
    for (const id of collectSiblings(parent.child, parent)) {
      if (placed.has(id)) { warnings.push(`Directory entry ${id} is referenced more than once; ignoring duplicate.`); continue; }
      const e = entries[id];
      if (e.typeCode === 0) continue;
      placed.add(id);
      e.parentId = parent.id;
      e.path = ppath ? ppath + '/' + e.name : e.name;
      parent.childIds.push(id);
      if (e.typeCode === 1) queue.push([e, e.path]);
    }
  }
  root.path = '';
  const orphans = entries.filter((e) => e.id !== 0 && (e.typeCode === 1 || e.typeCode === 2) && !placed.has(e.id));
  if (orphans.length) warnings.push(`${orphans.length} directory entr${orphans.length === 1 ? 'y is' : 'ies are'} not reachable from the root (orphaned): ${orphans.map((e) => printableName(e.name)).join(', ')}.`);

  // ---- Mini FAT and mini stream
  let miniFat = new Uint32Array(0);
  if (numMiniFatSectors || (firstMiniFatSector !== ENDOFCHAIN && firstMiniFatSector !== FREESECT)) {
    const mf = readRegular(firstMiniFatSector, null, 'MiniFAT');
    miniFat = new Uint32Array(Math.floor(mf.length / 4));
    for (let i = 0; i < miniFat.length; i++) miniFat[i] = u32(mf, i * 4);
  }
  let miniStream = null;
  const getMiniStream = () => {
    if (!miniStream) miniStream = readRegular(root.startSector, root.size, 'Mini stream');
    return miniStream;
  };

  const live = entries.filter((e) => e.id === 0 || placed.has(e.id));
  for (const e of live) e.inMiniStream = e.typeCode === 2 && e.size < miniStreamCutoff;

  res.ok = true;
  res.root = root;
  res.entries = live;
  res.allEntries = entries;
  res.orphans = orphans;
  res.streams = live.filter((e) => e.typeCode === 2);
  res.storages = live.filter((e) => e.typeCode === 1);
  res.miniFat = miniFat;

  res._read = (e) => {
    const label = `Stream "${printableName(e.path || e.name)}"`;
    if (e.typeCode === 2 && e.size < miniStreamCutoff) {
      const ms = getMiniStream();
      const sectors = chain(e.startSector, miniFat, miniFat.length + 1, label + ' (mini)');
      const out = new Uint8Array(Math.min(e.size, sectors.length * miniSectorSize));
      let pos = 0;
      for (const s of sectors) {
        if (pos >= out.length) break;
        const off = s * miniSectorSize;
        if (off >= ms.length) { warnings.push(`${label}: mini sector ${s} beyond the mini stream.`); break; }
        const n = Math.min(miniSectorSize, out.length - pos, ms.length - off);
        out.set(ms.subarray(off, off + n), pos);
        pos += n;
      }
      if (pos < e.size) warnings.push(`${label}: ${e.size} bytes declared, ${pos} read.`);
      return out.subarray(0, pos);
    }
    if (e.size > bytes.length * 2 + 1e6) {
      warnings.push(`${label}: declared size ${e.size} is absurd for a ${bytes.length}-byte file; reading what the chain holds.`);
      return readRegular(e.startSector, null, label);
    }
    return readRegular(e.startSector, e.size, label);
  };
  return res;
}

/** Find an entry by path (case-insensitive, '/' separated, root-relative). */
export function findEntry(cfb, path) {
  if (!cfb || !cfb.ok) return null;
  const want = String(path).replace(/^\/+/, '').toLowerCase();
  return cfb.entries.find((e) => e.path.toLowerCase() === want) || null;
}

export function readStream(cfb, pathOrEntry) {
  if (!cfb || !cfb.ok) return null;
  const e = typeof pathOrEntry === 'string' ? findEntry(cfb, pathOrEntry) : pathOrEntry;
  if (!e || e.typeCode !== 2) return null;
  try { return cfb._read(e); } catch (err) { cfb.warnings.push(`Reading "${e.path}" failed: ${err.message}`); return null; }
}

/** Children entries of a storage (entry object or path). */
export function childrenOf(cfb, storage) {
  const e = typeof storage === 'string' ? (storage === '' ? cfb.root : findEntry(cfb, storage)) : storage;
  if (!e) return [];
  return e.childIds.map((id) => cfb.allEntries[id]);
}

// ===========================================================================
// Property sets (MS-OLEPS)
// ===========================================================================
const FMTID_SUMMARY = 'F29F85E0-4FF9-1068-AB91-08002B27B3D9';
const FMTID_DOCSUMMARY = 'D5CDD502-2E9C-101B-9397-08002B2CF9AE';
const FMTID_USERDEFINED = 'D5CDD505-2E9C-101B-9397-08002B2CF9AE';

const SUMMARY_NAMES = {
  1: 'codepage', 2: 'title', 3: 'subject', 4: 'author', 5: 'keywords', 6: 'comments', 7: 'template',
  8: 'lastSavedBy', 9: 'revisionNumber', 10: 'totalEditTime', 11: 'lastPrinted', 12: 'created',
  13: 'lastSaved', 14: 'numPages', 15: 'numWords', 16: 'numChars', 17: 'thumbnail', 18: 'creatingApplication',
  19: 'security',
};
const DOCSUMMARY_NAMES = {
  1: 'codepage', 2: 'category', 3: 'presentationTarget', 4: 'bytes', 5: 'lines', 6: 'paragraphs', 7: 'slides',
  8: 'notes', 9: 'hiddenSlides', 10: 'mmClips', 11: 'scaleCrop', 12: 'headingPairs', 13: 'titlesOfParts',
  14: 'manager', 15: 'company', 16: 'linksUpToDate', 17: 'characters', 19: 'sharedDoc', 22: 'hyperlinksChanged',
  23: 'version', 26: 'contentType', 27: 'contentStatus', 28: 'language', 29: 'docVersion',
};
// MSI summary information reuses the SummaryInformation FMTID with different meanings.
export const MSI_SUMMARY_NAMES = {
  1: 'codepage', 2: 'title', 3: 'subject', 4: 'author', 5: 'keywords', 6: 'comments', 7: 'template (platform;languages)',
  8: 'lastSavedBy', 9: 'revisionNumber (package code)', 11: 'lastPrinted', 12: 'created', 13: 'lastSaved',
  14: 'pageCount (minimum installer version)', 15: 'wordCount (source image flags)', 16: 'charCount', 18: 'creatingApplication', 19: 'security',
};

const CODEPAGE_LABELS = {
  437: 'ibm437', 850: 'ibm850', 852: 'ibm852', 866: 'ibm866', 874: 'windows-874', 932: 'shift_jis', 936: 'gbk', 949: 'euc-kr',
  950: 'big5', 1200: 'utf-16le', 1250: 'windows-1250', 1251: 'windows-1251', 1252: 'windows-1252', 1253: 'windows-1253',
  1254: 'windows-1254', 1255: 'windows-1255', 1256: 'windows-1256', 1257: 'windows-1257', 1258: 'windows-1258',
  10000: 'macintosh', 20127: 'us-ascii', 28591: 'iso-8859-1', 28592: 'iso-8859-2', 65001: 'utf-8',
};

/** Decode bytes in a Windows code page; falls back to Latin-1 when unsupported. */
export function decodeCodepage(bytes, codepage) {
  const label = CODEPAGE_LABELS[codepage] || 'windows-1252';
  try { return new TextDecoder(label).decode(bytes); } catch { /* fall back */ }
  let s = '';
  for (let i = 0; i < bytes.length; i++) s += String.fromCharCode(bytes[i]);
  return s;
}

function readTypedValue(b, o, end, codepage, warnings, depth = 0) {
  if (o + 4 > end) return { value: undefined, size: 0 };
  const vt = u16(b, o);
  let p = o + 4;
  const str8 = () => {
    const n = u32(b, p); p += 4;
    if (n > end - p) { warnings.push(`Property string length ${n} exceeds the section.`); return ''; }
    let raw = b.subarray(p, p + n);
    p += n;
    if (codepage === 1200) return utf16z(raw, 0, raw.length);
    let z = raw.indexOf(0); if (z >= 0) raw = raw.subarray(0, z);
    return decodeCodepage(raw, codepage);
  };
  const str16 = () => {
    const n = u32(b, p); p += 4;
    if (n * 2 > end - p) { warnings.push(`Property wide string length ${n} exceeds the section.`); return ''; }
    const s = utf16z(b, p, n * 2); p += n * 2; p += (4 - (n * 2) % 4) % 4;
    return s;
  };
  switch (vt) {
    case 0x0002: return { value: (u16(b, p) << 16) >> 16, vt };
    case 0x0003: return { value: u32(b, p) | 0, vt };
    case 0x0012: return { value: u16(b, p), vt };
    case 0x0013: return { value: u32(b, p), vt };
    case 0x000B: return { value: u16(b, p) !== 0, vt };
    case 0x001E: return { value: str8(), vt };
    case 0x001F: return { value: str16(), vt };
    case 0x0040: return { value: filetimeToIso(b, p), raw: [u32(b, p), u32(b, p + 4)], duration: filetimeDuration(b, p), vt };
    case 0x0047: return { value: `(clipboard data, ${u32(b, p)} bytes)`, vt };
    case 0x000C: { // VARIANT
      if (depth > 2) return { value: undefined, vt };
      const r = readTypedValue(b, p, end, codepage, warnings, depth + 1);
      return { value: r.value, vt, size: (r.size || 0) + 4 };
    }
    default:
      if (vt & 0x1000) { // vector
        const base = vt & 0x0FFF;
        const n = u32(b, p); p += 4;
        if (n > 100000) { warnings.push(`Property vector count ${n} is absurd; skipped.`); return { value: [], vt }; }
        const arr = [];
        for (let i = 0; i < n && p < end; i++) {
          if (base === 0x000C) {
            const r = readTypedValue(b, p, end, codepage, warnings, depth + 1);
            arr.push(r.value);
            p = r.next || (p + 8);
          } else if (base === 0x001E) arr.push(str8());
          else if (base === 0x001F) arr.push(str16());
          else if (base === 0x0003 || base === 0x0013) { arr.push(u32(b, p) | 0); p += 4; }
          else { warnings.push(`Unsupported vector element type 0x${base.toString(16)}.`); break; }
        }
        return { value: arr, vt };
      }
      return { value: `(unsupported type 0x${vt.toString(16)})`, vt };
  }
}

// readTypedValue for VARIANT inside vectors needs to know where it stopped; wrap it.
function readTypedValueNext(b, o, end, codepage, warnings, depth) {
  // re-implemented minimal length computation for the vector-of-variant case
  const vt = u16(b, o);
  let p = o + 4;
  if (vt === 0x001E) { const n = u32(b, p); p += 4 + n; p += (4 - (n % 4)) % 4; }
  else if (vt === 0x001F) { const n = u32(b, p); p += 4 + n * 2; p += (4 - ((n * 2) % 4)) % 4; }
  else if (vt === 0x0003 || vt === 0x0013 || vt === 0x000B || vt === 0x0002 || vt === 0x0012) p += 4;
  else if (vt === 0x0040) p += 8;
  else p += 4;
  const r = readTypedValue(b, o, end, codepage, warnings, depth);
  return { value: r.value, next: p };
}
// patch the vector-of-variant path to use the length-aware reader
const _rtv = readTypedValue;
function readTyped(b, o, end, codepage, warnings, depth = 0) {
  const vt = u16(b, o);
  if (vt === 0x100C) {
    let p = o + 4;
    const n = u32(b, p); p += 4;
    if (n > 100000) { warnings.push(`Property vector count ${n} is absurd; skipped.`); return { value: [], vt }; }
    const arr = [];
    for (let i = 0; i < n && p + 4 <= end; i++) {
      const r = readTypedValueNext(b, p, end, codepage, warnings, depth + 1);
      arr.push(r.value);
      p = r.next;
    }
    return { value: arr, vt };
  }
  return _rtv(b, o, end, codepage, warnings, depth);
}

/**
 * Parse a property set stream. Returns { sections: [{ fmtid, properties: {id: value}, named: {} }], codepage, warnings }.
 * `kind` selects the id -> name map: 'summary' | 'docsummary' | 'msi'.
 */
export function parsePropertySet(data, kind = 'auto') {
  const warnings = [];
  const out = { sections: [], warnings, props: {} };
  if (!data || data.length < 28) { warnings.push('Property set stream too short.'); return out; }
  const byteOrder = u16(data, 0);
  if (byteOrder !== 0xFFFE) warnings.push(`Property set byte order 0x${byteOrder.toString(16)} (expected 0xFFFE).`);
  const numSections = u32(data, 24);
  if (numSections > 16) { warnings.push(`Absurd section count ${numSections}; reading at most 2.`); }
  const n = Math.min(numSections, 16);
  for (let s = 0; s < n; s++) {
    const ho = 28 + s * 20;
    if (ho + 20 > data.length) { warnings.push('Section header beyond the stream.'); break; }
    const fmtid = clsidToString(data, ho);
    const off = u32(data, ho + 16);
    if (off + 8 > data.length) { warnings.push(`Section ${s} offset ${off} beyond the stream.`); continue; }
    const size = u32(data, off);
    const end = Math.min(data.length, off + size);
    const count = u32(data, off + 4);
    if (count > 10000) { warnings.push(`Section ${s}: absurd property count ${count}.`); continue; }
    let codepage = 1252;
    const pairs = [];
    for (let i = 0; i < count; i++) {
      const po = off + 8 + i * 8;
      if (po + 8 > end) { warnings.push(`Section ${s}: property table truncated.`); break; }
      pairs.push([u32(data, po), u32(data, po + 4)]);
    }
    const cp = pairs.find((p) => p[0] === 1);
    if (cp && off + cp[1] + 6 <= end) codepage = u16(data, off + cp[1] + 4);
    const sec = { fmtid, codepage, properties: {}, named: {}, dictionary: null };
    let names = {};
    if (fmtid === FMTID_SUMMARY) names = kind === 'msi' ? MSI_SUMMARY_NAMES : SUMMARY_NAMES;
    else if (fmtid === FMTID_DOCSUMMARY) names = DOCSUMMARY_NAMES;
    // dictionary (property id 0) in user-defined section
    const dictPair = pairs.find((p) => p[0] === 0);
    if (dictPair) {
      const dict = {};
      let p = off + dictPair[1];
      const nd = u32(data, p); p += 4;
      for (let i = 0; i < nd && i < 10000 && p + 8 <= end; i++) {
        const pid = u32(data, p); const len = u32(data, p + 4); p += 8;
        if (codepage === 1200) { dict[pid] = utf16z(data, p, len * 2); p += len * 2; p += (4 - (len * 2) % 4) % 4; }
        else { let raw = data.subarray(p, Math.min(end, p + len)); const z = raw.indexOf(0); if (z >= 0) raw = raw.subarray(0, z); dict[pid] = decodeCodepage(raw, codepage); p += len; }
      }
      sec.dictionary = dict;
    }
    for (const [pid, poff] of pairs) {
      if (pid === 0) continue;
      const vo = off + poff;
      if (vo + 4 > end) { warnings.push(`Property ${pid} offset beyond the section.`); continue; }
      let r;
      try { r = readTyped(data, vo, end, codepage, warnings); } catch (e) { warnings.push(`Property ${pid}: ${e.message}`); continue; }
      let v = r.value;
      const name = (sec.dictionary && sec.dictionary[pid]) || names[pid] || `property_${pid}`;
      if (name === 'totalEditTime' && r.vt === 0x0040) v = r.duration; // seconds
      sec.properties[pid] = v;
      sec.named[name] = v;
    }
    out.sections.push(sec);
    if (s === 0) Object.assign(out.props, sec.named);
    else if (fmtid === FMTID_USERDEFINED) out.userDefined = sec.named;
  }
  return out;
}

/** Read SummaryInformation and DocumentSummaryInformation from a CFB. */
export function readOleProperties(cfb, kind = 'auto') {
  const result = { summary: null, docSummary: null, userDefined: null, warnings: [] };
  if (!cfb || !cfb.ok) return result;
  const isMsi = kind === 'msi' || (cfb.root && cfb.root.clsid && /^000C108[246]-/.test(cfb.root.clsid));
  const si = readStream(cfb, '\x05SummaryInformation');
  if (si) {
    const p = parsePropertySet(si, isMsi ? 'msi' : 'summary');
    result.summary = p.props;
    result.warnings.push(...p.warnings.map((w) => 'SummaryInformation: ' + w));
  }
  const dsi = readStream(cfb, '\x05DocumentSummaryInformation');
  if (dsi) {
    const p = parsePropertySet(dsi, 'docsummary');
    result.docSummary = p.props;
    if (p.userDefined) result.userDefined = p.userDefined;
    result.warnings.push(...p.warnings.map((w) => 'DocumentSummaryInformation: ' + w));
  }
  return result;
}

export function formatDuration(secs) {
  if (typeof secs !== 'number') return String(secs);
  const h = Math.floor(secs / 3600), m = Math.floor((secs % 3600) / 60), s = secs % 60;
  return `${h}h ${m}m ${s}s (${secs} s)`;
}
