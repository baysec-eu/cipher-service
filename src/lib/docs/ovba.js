/**
 * VBA project reader, MS-OVBA.
 *
 * decompressOvba(bytes, offset?) -> { data: Uint8Array, warnings[] }   (2.4.1 CompressedContainer)
 * parseDirStream(bytes)          -> { project: {...}, modules: [...], references: [...], warnings[] }
 * parseProjectStream(text)       -> { properties, modules, hostExtenders, protection, warnings[] }
 * findVbaProjects(cfb)           -> [{ root: 'Macros' | '' | '_VBA_PROJECT_CUR' ..., vbaPath }]
 * extractVba(cfb, label?)        -> { projects: [{ root, dir, project, modules: [{ name, type, stream,
 *                                     textOffset, streamSize, source, sourceBytes, pcodeSize, stomping? }] }],
 *                                     warnings[] }
 * extractVbaFromPpt(cfb)         -> list of embedded CFBs found in "PowerPoint Document" ExOleObjStg records
 */

import { parseCFB, readStream, findEntry, childrenOf, decodeCodepage, printableName } from './cfb.js';
import { tolerantInflate } from './officeUtils.js';

// ---------------------------------------------------------------------------
// 2.4.1 Compression - decompression only
// ---------------------------------------------------------------------------
export function decompressOvba(src, start = 0) {
  const warnings = [];
  const out = [];
  if (!src || start >= src.length) return { data: new Uint8Array(0), warnings: ['Empty compressed container.'] };
  if (src[start] !== 0x01) warnings.push(`Compressed container signature is 0x${src[start].toString(16)} (expected 0x01).`);
  let pos = start + 1;
  let chunkNo = 0;
  while (pos < src.length) {
    if (pos + 2 > src.length) { warnings.push(`Truncated chunk header at offset ${pos}.`); break; }
    const header = src[pos] | (src[pos + 1] << 8);
    const size = (header & 0x0FFF) + 3;
    const sig = (header >> 12) & 0x07;
    const flag = (header >> 15) & 1;
    if (sig !== 3) warnings.push(`Chunk ${chunkNo} at offset ${pos}: signature ${sig} (expected 3).`);
    const chunkEnd = Math.min(src.length, pos + size);
    const decompressedChunkStart = out.length;
    pos += 2;
    if (flag === 0) {
      // uncompressed chunk: 4096 raw bytes
      const n = Math.min(4096, src.length - pos);
      for (let i = 0; i < n; i++) out.push(src[pos + i]);
      if (n < 4096) warnings.push(`Uncompressed chunk ${chunkNo} truncated (${n} of 4096 bytes).`);
      pos += 4096;
    } else {
      while (pos < chunkEnd) {
        const flagByte = src[pos++];
        for (let bit = 0; bit < 8 && pos < chunkEnd; bit++) {
          if ((flagByte & (1 << bit)) === 0) {
            out.push(src[pos++]);
          } else {
            if (pos + 2 > chunkEnd) { warnings.push(`Truncated copy token in chunk ${chunkNo}.`); pos = chunkEnd; break; }
            const token = src[pos] | (src[pos + 1] << 8);
            pos += 2;
            const difference = out.length - decompressedChunkStart;
            let bitCount = 4;
            while ((1 << bitCount) < difference) bitCount++;
            if (bitCount > 12) bitCount = 12;
            const lengthMask = 0xFFFF >> bitCount;
            const offsetMask = (~lengthMask) & 0xFFFF;
            const length = (token & lengthMask) + 3;
            const offset = ((token & offsetMask) >> (16 - bitCount)) + 1;
            const copySrc = out.length - offset;
            if (copySrc < decompressedChunkStart) {
              warnings.push(`Copy token in chunk ${chunkNo} points before the chunk start; chunk abandoned.`);
              pos = chunkEnd; break;
            }
            for (let k = 0; k < length; k++) out.push(out[copySrc + k]);
          }
        }
      }
      pos = chunkEnd;
    }
    chunkNo++;
  }
  return { data: Uint8Array.from(out), warnings };
}

// ---------------------------------------------------------------------------
// dir stream (2.3.4.2)
// ---------------------------------------------------------------------------
const u16 = (b, o) => (o + 2 <= b.length ? b[o] | (b[o + 1] << 8) : 0);
const u32 = (b, o) => (o + 4 <= b.length ? (b[o] | (b[o + 1] << 8) | (b[o + 2] << 16) | (b[o + 3] << 24)) >>> 0 : 0);

function utf16le(b) {
  let s = '';
  for (let i = 0; i + 1 < b.length; i += 2) s += String.fromCharCode(b[i] | (b[i + 1] << 8));
  return s;
}

const SYSKIND = { 0: '16-bit Windows', 1: '32-bit Windows', 2: 'Macintosh', 3: '64-bit Windows' };

export function parseDirStream(dir) {
  const warnings = [];
  const project = { codepage: 1252 };
  const modules = [];
  const references = [];
  let cur = null;
  let pos = 0;
  let declaredModules = null;
  let guard = 0;
  const raw = (b) => decodeCodepage(b, project.codepage);
  while (pos + 6 <= dir.length) {
    if (++guard > 100000) { warnings.push('dir stream: too many records; stopped.'); break; }
    const id = u16(dir, pos);
    let size = u32(dir, pos + 2);
    let dataStart = pos + 6;
    if (id === 0x0009) size = 6; // PROJECTVERSION: Reserved=4 then MajorVersion(4)+MinorVersion(2)
    if (dataStart + size > dir.length) {
      warnings.push(`dir stream: record 0x${id.toString(16)} at ${pos} claims ${size} bytes beyond the stream end.`);
      size = Math.max(0, dir.length - dataStart);
    }
    const d = dir.subarray(dataStart, dataStart + size);
    pos = dataStart + size;
    switch (id) {
      case 0x0001: project.syskind = SYSKIND[u32(d, 0)] || `unknown (${u32(d, 0)})`; break;
      case 0x004A: project.compatVersion = u32(d, 0); break;
      case 0x0002: project.lcid = u32(d, 0); break;
      case 0x0014: project.lcidInvoke = u32(d, 0); break;
      case 0x0003: project.codepage = u16(d, 0); break;
      case 0x0004: project.name = raw(d); break;
      case 0x0005: project.docString = raw(d); break;
      case 0x0040: project.docStringUnicode = utf16le(d); break;
      case 0x0006: project.helpFile = raw(d); break;
      case 0x003D: project.helpFile2 = raw(d); break;
      case 0x0007: project.helpContext = u32(d, 0); break;
      case 0x0008: project.libFlags = u32(d, 0); break;
      case 0x0009: project.version = `${u32(d, 0)}.${u16(d, 4)}`; break;
      case 0x000C: project.constants = raw(d); break;
      case 0x003C: project.constantsUnicode = utf16le(d); break;
      case 0x0016: references.push({ name: raw(d) }); break;
      case 0x003E: if (references.length) references[references.length - 1].nameUnicode = utf16le(d); break;
      case 0x000D: { // REFERENCEREGISTERED: SizeOfLibid, Libid, Reserved1, Reserved2
        const n = u32(d, 0);
        const ref = references.length ? references[references.length - 1] : (references.push({}), references[references.length - 1]);
        ref.kind = 'registered'; ref.libid = raw(d.subarray(4, 4 + n)); break;
      }
      case 0x000E: { // REFERENCEPROJECT
        const n = u32(d, 0);
        const ref = references.length ? references[references.length - 1] : (references.push({}), references[references.length - 1]);
        ref.kind = 'project'; ref.libid = raw(d.subarray(4, 4 + n)); break;
      }
      case 0x002F: { // REFERENCECONTROL (twiddled part)
        const n = u32(d, 0);
        const ref = references.length ? references[references.length - 1] : (references.push({}), references[references.length - 1]);
        ref.kind = 'control'; ref.libid = raw(d.subarray(4, 4 + n)); break;
      }
      case 0x0033: { // REFERENCEORIGINAL
        const ref = references.length ? references[references.length - 1] : (references.push({}), references[references.length - 1]);
        ref.originalLibid = raw(d); break;
      }
      case 0x0030: { // REFERENCECONTROL extended part: SizeOfLibidExtended, LibidExtended, ...
        const n = u32(d, 0);
        if (references.length) references[references.length - 1].libidExtended = raw(d.subarray(4, 4 + n));
        break;
      }
      case 0x000F: declaredModules = u16(d, 0); project.declaredModules = declaredModules; break;
      case 0x0013: project.cookie = u16(d, 0); break;
      case 0x0019: cur = { name: raw(d), type: 'unknown', readOnly: false, private: false }; modules.push(cur); break;
      case 0x0047: if (cur) cur.nameUnicode = utf16le(d); break;
      case 0x001A: if (cur) cur.streamName = raw(d); break;
      case 0x0032: if (cur) cur.streamNameUnicode = utf16le(d); break;
      case 0x001C: if (cur) cur.docString = raw(d); break;
      case 0x0048: if (cur) cur.docStringUnicode = utf16le(d); break;
      case 0x0031: if (cur) cur.textOffset = u32(d, 0); break;
      case 0x001E: if (cur) cur.helpContext = u32(d, 0); break;
      case 0x002C: if (cur) cur.cookie = u16(d, 0); break;
      case 0x0021: if (cur) cur.type = 'standard'; break;
      case 0x0022: if (cur) cur.type = 'document/class'; break;
      case 0x0025: if (cur) cur.readOnly = true; break;
      case 0x0028: if (cur) cur.private = true; break;
      case 0x002B: cur = null; break;
      case 0x0010: break; // end of dir stream
      default:
        warnings.push(`dir stream: unknown record id 0x${id.toString(16).padStart(4, '0')} (${size} bytes) at offset ${pos - size - 6}.`);
    }
    if (id === 0x0010) break;
  }
  if (declaredModules != null && declaredModules !== modules.length) {
    warnings.push(`dir stream declares ${declaredModules} module(s) but ${modules.length} MODULE record(s) were found.`);
  }
  return { project, modules, references, warnings };
}

// ---------------------------------------------------------------------------
// PROJECT stream (2.3.1) and data encryption (2.4.3)
// ---------------------------------------------------------------------------
/** Decrypt an encrypted PROJECT value (hex string). Returns { ok, data, version, projKey, error }. */
export function decryptProjectValue(hexStr) {
  const clean = String(hexStr || '').replace(/^"|"$/g, '').trim();
  if (!/^[0-9a-fA-F]*$/.test(clean) || clean.length < 6 || clean.length % 2) return { ok: false, error: 'not an even-length hex string' };
  const b = new Uint8Array(clean.length / 2);
  for (let i = 0; i < b.length; i++) b[i] = parseInt(clean.substr(i * 2, 2), 16);
  const seed = b[0];
  const version = seed ^ b[1];
  const projKey = seed ^ b[2];
  let unencByte1 = projKey, encByte1 = b[2], encByte2 = b[1];
  let p = 3;
  const dec = () => {
    if (p >= b.length) return null;
    const be = b[p++];
    const v = (be ^ ((encByte2 + unencByte1) & 0xFF)) & 0xFF;
    encByte2 = encByte1; encByte1 = be; unencByte1 = v;
    return v;
  };
  const ignoredLength = (seed & 6) >> 1;
  for (let i = 0; i < ignoredLength; i++) if (dec() === null) return { ok: false, error: 'truncated' };
  let len = 0;
  for (let i = 0; i < 4; i++) { const v = dec(); if (v === null) return { ok: false, error: 'truncated' }; len |= v << (8 * i); }
  len >>>= 0;
  if (len > b.length) return { ok: false, error: `data length ${len} exceeds the value`, version, projKey };
  const data = new Uint8Array(len);
  for (let i = 0; i < len; i++) { const v = dec(); if (v === null) return { ok: false, error: 'truncated data', version, projKey }; data[i] = v; }
  return { ok: true, data, version, projKey };
}

export function parseProjectStream(text) {
  const warnings = [];
  const properties = {};
  const modules = [];
  const hostExtenders = [];
  const workspace = [];
  let section = '';
  for (const rawLine of String(text).split(/\r\n|\n|\r/)) {
    const line = rawLine.trim();
    if (!line) continue;
    if (/^\[.*\]$/.test(line)) { section = line.slice(1, -1); continue; }
    const eq = line.indexOf('=');
    if (eq < 0) { warnings.push(`PROJECT: unparsed line "${line}"`); continue; }
    const key = line.slice(0, eq).trim();
    const value = line.slice(eq + 1).trim();
    if (section === 'Host Extender Info') { hostExtenders.push({ key, value }); continue; }
    if (section === 'Workspace') { workspace.push({ key, value }); continue; }
    if (/^(Module|Document|Class|BaseClass|Package)$/i.test(key)) {
      const [name, extra] = value.split('/');
      modules.push({ kind: key, name, extra: extra || '' });
      continue;
    }
    properties[key] = value;
  }
  // Protection
  const protection = { userProtected: null, hostProtected: null, vbeProtected: null, passwordProtected: null, visible: null, notes: [] };
  const cmg = properties.CMG ? decryptProjectValue(properties.CMG) : null;
  if (cmg && cmg.ok && cmg.data.length >= 4) {
    const st = u32(cmg.data, 0);
    protection.userProtected = !!(st & 1);
    protection.hostProtected = !!(st & 2);
    protection.vbeProtected = !!(st & 4);
    protection.protectionState = st;
  } else if (properties.CMG) protection.notes.push('CMG value could not be decrypted: ' + (cmg && cmg.error));
  const dpb = properties.DPB ? decryptProjectValue(properties.DPB) : null;
  if (dpb && dpb.ok) {
    if (dpb.data.length === 1 && dpb.data[0] === 0) protection.passwordProtected = false;
    else if (dpb.data.length === 29) protection.passwordProtected = true, protection.passwordForm = 'hash';
    else if (dpb.data.length > 1) protection.passwordProtected = true, protection.passwordForm = `${dpb.data.length}-byte data`;
  } else if (properties.DPB) protection.notes.push('DPB value could not be decrypted: ' + (dpb && dpb.error));
  const gc = properties.GC ? decryptProjectValue(properties.GC) : null;
  if (gc && gc.ok && gc.data.length) protection.visible = gc.data[0] === 0xFF;
  else if (properties.GC) protection.notes.push('GC value could not be decrypted: ' + (gc && gc.error));
  return { properties, modules, hostExtenders, workspace, protection, warnings };
}

// ---------------------------------------------------------------------------
// Locate and extract VBA projects inside a CFB
// ---------------------------------------------------------------------------
export function findVbaProjects(cfb) {
  const out = [];
  if (!cfb || !cfb.ok) return out;
  for (const e of cfb.entries) {
    if (e.typeCode !== 1 && e.typeCode !== 5) continue;
    if (e.typeCode === 1 && e.name.toUpperCase() !== 'VBA') continue;
    if (e.typeCode === 5) continue;
    const dir = childrenOf(cfb, e).find((c) => c.typeCode === 2 && c.name.toLowerCase() === 'dir');
    if (!dir) continue;
    const parent = e.parentId === 0 ? '' : cfb.allEntries[e.parentId].path;
    out.push({ root: parent, vbaPath: e.path });
  }
  return out;
}

/** Printable ASCII runs that look like text literals (>= 6 chars, mostly letters / spaces). */
function literalRuns(b) {
  const out = [];
  let cur = '';
  const flush = () => {
    if (cur.length >= 6) {
      const letters = (cur.match(/[A-Za-z]/g) || []).length;
      const ok = letters >= 4 && (letters + (cur.match(/[ .:/\\_-]/g) || []).length) / cur.length >= 0.75;
      if (ok && !out.includes(cur)) out.push(cur);
    }
    cur = '';
  };
  for (let i = 0; i < b.length; i++) { const c = b[i]; if (c >= 0x20 && c < 0x7F) cur += String.fromCharCode(c); else flush(); }
  flush();
  return out;
}

function stripAttributes(src) {
  return src.split(/\r\n|\n|\r/).filter((l) => !/^\s*Attribute\s+VB_/i.test(l)).join('\n');
}

export function extractVba(cfb) {
  const warnings = [];
  const projects = [];
  for (const loc of findVbaProjects(cfb)) {
    const pre = loc.root ? loc.root + '/' : '';
    const dirBytes = readStream(cfb, loc.vbaPath + '/dir');
    if (!dirBytes) { warnings.push(`${loc.vbaPath}/dir could not be read.`); continue; }
    const dd = decompressOvba(dirBytes);
    const dir = parseDirStream(dd.data);
    const proj = { root: loc.root, vbaPath: loc.vbaPath, dir, modules: [], warnings: [...dd.warnings.map((w) => 'dir: ' + w), ...dir.warnings] };
    const projectBytes = readStream(cfb, pre + 'PROJECT');
    if (projectBytes) {
      proj.projectText = decodeCodepage(projectBytes, dir.project.codepage);
      proj.project = parseProjectStream(proj.projectText);
    } else proj.warnings.push('PROJECT stream not found.');
    const perfCache = readStream(cfb, loc.vbaPath + '/_VBA_PROJECT');
    proj.vbaProjectStreamSize = perfCache ? perfCache.length : null;
    if (perfCache && perfCache.length >= 7) {
      proj.vbaProjectVersion = u16(perfCache, 2);
    }
    const seen = new Set();
    for (const m of dir.modules) {
      const streamName = m.streamNameUnicode || m.streamName || m.name;
      const path = loc.vbaPath + '/' + streamName;
      const entry = findEntry(cfb, path) || findEntry(cfb, loc.vbaPath + '/' + (m.streamName || ''));
      seen.add(entry ? entry.id : -1);
      const mod = { name: m.nameUnicode || m.name, type: m.type, stream: streamName, streamPath: entry ? entry.path : path, textOffset: m.textOffset, readOnly: m.readOnly, private: m.private, warnings: [] };
      if (!entry) { mod.warnings.push(`Module stream "${printableName(path)}" not found.`); mod.source = ''; proj.modules.push(mod); continue; }
      const data = readStream(cfb, entry) || new Uint8Array(0);
      mod.streamSize = data.length;
      const off = m.textOffset == null ? 0 : m.textOffset;
      mod.pcodeSize = Math.min(off, data.length);
      if (off >= data.length) {
        mod.sourceBytes = new Uint8Array(0);
        mod.source = '';
        mod.warnings.push(`Text offset ${off} is at or beyond the stream size ${data.length}: no compressed source present.`);
      } else {
        const r = decompressOvba(data, off);
        mod.sourceBytes = r.data;
        mod.source = decodeCodepage(r.data, dir.project.codepage);
        mod.warnings.push(...r.warnings);
      }
      const meaningful = stripAttributes(mod.source).replace(/\s+/g, '');
      mod.codeLines = stripAttributes(mod.source).split('\n').filter((l) => l.trim()).length;
      // Simple VBA stomping heuristic. Every saved module carries a compiled region before the
      // source text, even an empty one, so presence alone proves nothing. Flag when
      //  (a) the compressed source is missing although a compiled region exists, or
      //  (b) the compiled region holds text literals that do not occur in the source
      //      (string constants survive in compiled code; a stomped module keeps them there only).
      const pcodeStrings = mod.pcodeSize > 0 ? literalRuns(data.subarray(0, mod.pcodeSize)) : [];
      const srcLower = mod.source.toLowerCase();
      // a run counts as present when any 8-character window of it occurs in the source
      // (runs can carry a few adjacent non-text bytes that happen to be printable)
      const inSource = (t) => {
        const lt = t.toLowerCase();
        if (lt.length <= 8) return srcLower.includes(lt);
        for (let k = 0; k + 8 <= lt.length; k++) if (srcLower.includes(lt.slice(k, k + 8))) return true;
        return false;
      };
      const orphanLits = pcodeStrings.filter((t) => !inSource(t) && t.toLowerCase() !== String(mod.name).toLowerCase());
      mod.pcodeStrings = pcodeStrings;
      if (mod.pcodeSize > 0 && !mod.source) {
        mod.stomping = { suspected: true, reason: 'compressed source missing while a compiled code region is present', evidence: orphanLits };
      } else if (mod.pcodeSize > 0 && orphanLits.length) {
        mod.stomping = { suspected: true, reason: (meaningful ? 'compiled code contains text literals absent from the source' : 'source has no code beyond attributes but compiled code contains text literals') + ': ' + orphanLits.map((x) => JSON.stringify(x)).join(', '), evidence: orphanLits };
      }
      proj.modules.push(mod);
    }
    // streams in the VBA storage not referenced by dir
    const vbaStorage = findEntry(cfb, loc.vbaPath);
    const known = new Set(['dir', '_vba_project', '_srp_0', '_srp_1', '_srp_2', '_srp_3', '_srp_4', '_srp_5', 'project', '__srp_0', '__srp_1', '__srp_2', '__srp_3']);
    proj.unreferencedStreams = childrenOf(cfb, vbaStorage).filter((c) => c.typeCode === 2 && !seen.has(c.id) && !known.has(c.name.toLowerCase()) && !/^__?srp_\d+$/i.test(c.name)).map((c) => ({ path: c.path, size: c.size }));
    // project-level stomping signal: dir module names vs PROJECT stream module names
    if (proj.project) {
      const dirNames = new Set(proj.modules.map((m) => m.name.toLowerCase()));
      const projNames = proj.project.modules.filter((m) => /^(Module|Document|Class)$/i.test(m.kind)).map((m) => m.name.toLowerCase());
      proj.projectModuleMismatch = projNames.filter((n) => !dirNames.has(n));
    }
    projects.push(proj);
  }
  return { projects, warnings };
}

// ---------------------------------------------------------------------------
// PowerPoint 97-2003: VBA project and OLE objects live zlib-compressed in
// ExOleObjStg records (recType 0x1011) inside the "PowerPoint Document" stream.
// ---------------------------------------------------------------------------
export function pptEmbeddedStorages(cfb) {
  const out = [];
  const warnings = [];
  const doc = readStream(cfb, 'PowerPoint Document');
  if (!doc) return { storages: out, warnings };
  // Records: recVerInstance u16, recType u16, recLen u32. Walk linearly, descending into containers.
  const walk = (start, end, depth) => {
    let p = start;
    let guard = 0;
    while (p + 8 <= end) {
      if (++guard > 1000000) { warnings.push('PowerPoint record walk: too many records; stopped.'); return; }
      const verInst = u16(doc, p), type = u16(doc, p + 2), len = u32(doc, p + 4);
      const ver = verInst & 0x0F, inst = verInst >> 4;
      const body = p + 8;
      if (body + len > end) { if (depth === 0) warnings.push(`PowerPoint record 0x${type.toString(16)} at ${p} runs past its container; stopped.`); return; }
      if (ver === 0x0F && depth < 32) walk(body, body + len, depth + 1);
      else if (type === 0x1011) {
        let data = doc.subarray(body, body + len);
        let note = 'uncompressed';
        if (inst === 1 && data.length > 4) {
          const declared = u32(data, 0);
          const r = tolerantInflate(data.subarray(4), true);
          if (r.data.length) {
            note = `zlib, ${declared} bytes declared, ${r.data.length} decompressed${r.complete ? '' : ' (stream incomplete, partial output kept)'}`;
            data = r.data;
          } else { warnings.push(`ExOleObjStg at ${p}: decompression failed.`); data = null; }
        }
        if (data) out.push({ offset: p, compressed: inst === 1, note, bytes: data });
      }
      p = body + len;
    }
  };
  walk(0, doc.length, 0);
  return { storages: out, warnings };
}

/** Parse a nested CFB (embedded storage) safely. */
export function parseNestedCFB(bytes) {
  try { return parseCFB(bytes); } catch (e) { return { ok: false, error: e.message, warnings: [] }; }
}
