/**
 * Embedded OLE object structures (MS-OLEDS).
 *
 * parseOle10Native(bytes, { hasSizeHeader })  -> { fileName, sourcePath, tempPath, payload, nativeSize, unicode..., warnings[] }
 * parseCompObj(bytes)                         -> { userType, clipboardFormat, progId, unicode..., warnings[] }
 * parseOleStream(bytes)                       -> { version, linked, monikers: [...] }  (\x01Ole stream)
 * findMonikers(bytes)                         -> [{ type, clsid, url|path }]  (URL / file monikers anywhere)
 * parseOle1Object(bytes)                      -> { className, topic, item, formatId, dataSize, data, extra }  (OLE 1.0, used by RTF)
 * collectCfbObjects(cfb)                      -> [{ storage, kind, clsid, clsidName, compObj, native, oleStream, ... }]
 */

import { readStream, childrenOf, printableName } from './cfb.js';
import { u16, u32, latin1, utf16le, cstr, hashes, sniffMagic } from './officeUtils.js';
import { trimEndNul } from '../util/trimEnd.js';

const URL_MONIKER = [0xE0, 0xC9, 0xEA, 0x79, 0xF9, 0xBA, 0xCE, 0x11, 0x8C, 0x82, 0x00, 0xAA, 0x00, 0x4B, 0xA9, 0x0B];
const FILE_MONIKER = [0x03, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46];
const COMPOSITE_MONIKER = [0x09, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46];
const SOAP_MONIKER = [0xC7, 0xB0, 0xAB, 0xEC, 0x19, 0x7F, 0xD2, 0x11, 0x97, 0x8E, 0x00, 0x00, 0xF8, 0x75, 0x7E, 0x2A];
const SCRIPT_MONIKER = [0xD3, 0x0B, 0x29, 0x06, 0xAA, 0x48, 0xD2, 0x11, 0x84, 0x32, 0x00, 0x60, 0x08, 0xC3, 0xFB, 0xFC];

function matchAt(b, o, sig) { if (o + sig.length > b.length) return false; for (let i = 0; i < sig.length; i++) if (b[o + i] !== sig[i]) return false; return true; }

export function parseOle10Native(b, opts = {}) {
  const warnings = [];
  const out = { warnings };
  if (!b || b.length < 6) { warnings.push('Ole10Native stream too short.'); return out; }
  let p = 0;
  if (opts.hasSizeHeader !== false) { out.nativeSize = u32(b, 0); p = 4; if (out.nativeSize > b.length - 4) warnings.push(`Declared native size ${out.nativeSize} exceeds the ${b.length - 4} bytes available.`); }
  out.type = u16(b, p); p += 2;
  const fn = cstr(b, p, 1024); out.fileName = fn.str; p = fn.next;
  const sp = cstr(b, p, 1024); out.sourcePath = sp.str; p = sp.next;
  if (p + 8 > b.length) { out.linkOnly = true; warnings.push('No embedded data: object is a link or truncated.'); return out; }
  out.unknown1 = u32(b, p); p += 4;
  const tempLen = u32(b, p); p += 4;
  if (tempLen > b.length - p) { warnings.push(`Temp path length ${tempLen} exceeds the stream.`); out.tempPath = ''; return out; }
  out.tempPath = cstr(b, p, tempLen).str; p += tempLen;
  if (p + 4 > b.length) { out.linkOnly = true; warnings.push('No payload size field (link only).'); return out; }
  const size = u32(b, p); p += 4;
  out.payloadDeclaredSize = size;
  if (size > b.length - p) warnings.push(`Payload size ${size} exceeds the ${b.length - p} bytes left; payload truncated.`);
  out.payload = b.subarray(p, Math.min(b.length, p + size));
  p += out.payload.length;
  // optional Unicode trailer: temp path, file name, source path (each u32 char count + UTF-16)
  const uni = [];
  for (let k = 0; k < 3 && p + 4 <= b.length; k++) {
    const n = u32(b, p);
    if (n === 0 || n > 4096 || p + 4 + n * 2 > b.length) break;
    uni.push(trimEndNul(utf16le(b, p + 4, p + 4 + n * 2)));
    p += 4 + n * 2;
  }
  if (uni.length === 3) { out.tempPathUnicode = uni[0]; out.fileNameUnicode = uni[1]; out.sourcePathUnicode = uni[2]; }
  out.trailingBytes = Math.max(0, b.length - p);
  out.hashes = hashes(out.payload);
  out.magic = sniffMagic(out.payload);
  return out;
}

function lpAnsi(b, p, warnings, label) {
  const n = u32(b, p);
  if (n > 0x10000 || p + 4 + n > b.length) { warnings.push(`${label}: length ${n} invalid.`); return { str: '', next: b.length }; }
  let s = latin1(b, p + 4, p + 4 + n);
  const z = s.indexOf('\0'); if (z >= 0) s = s.slice(0, z);
  return { str: s, next: p + 4 + n };
}
function lpUnicode(b, p, warnings, label) {
  const n = u32(b, p);
  if (n > 0x10000 || p + 4 + n * 2 > b.length) { warnings.push(`${label}: length ${n} invalid.`); return { str: '', next: b.length }; }
  let s = utf16le(b, p + 4, p + 4 + n * 2);
  const z = s.indexOf('\0'); if (z >= 0) s = s.slice(0, z);
  return { str: s, next: p + 4 + n * 2 };
}

const CF_NAMES = { 1: 'CF_TEXT', 2: 'CF_BITMAP', 3: 'CF_METAFILEPICT', 8: 'CF_DIB', 14: 'CF_ENHMETAFILE' };

export function parseCompObj(b) {
  const warnings = [];
  const out = { warnings };
  if (!b || b.length < 28) { warnings.push('CompObj stream too short.'); return out; }
  out.version = u32(b, 4);
  let p = 28;
  let r = lpAnsi(b, p, warnings, 'AnsiUserType'); out.userType = r.str; p = r.next;
  if (p + 4 > b.length) return out;
  const marker = u32(b, p);
  if (marker === 0xFFFFFFFF || marker === 0xFFFFFFFE) { const id = u32(b, p + 4); out.clipboardFormat = CF_NAMES[id] || `clipboard format ${id}`; p += 8; }
  else if (marker === 0) { out.clipboardFormat = ''; p += 4; }
  else { r = lpAnsi(b, p, warnings, 'AnsiClipboardFormat'); out.clipboardFormat = r.str; p = r.next; }
  if (p + 4 > b.length) return out;
  r = lpAnsi(b, p, warnings, 'ProgID'); out.progId = r.str; p = r.next;
  if (p + 4 <= b.length && u32(b, p) === 0x71B239F4) {
    p += 4;
    r = lpUnicode(b, p, warnings, 'UnicodeUserType'); out.userTypeUnicode = r.str; p = r.next;
    if (p + 4 <= b.length) {
      const m2 = u32(b, p);
      if (m2 === 0xFFFFFFFF || m2 === 0xFFFFFFFE) p += 8;
      else if (m2 === 0) p += 4;
      else { r = lpUnicode(b, p, warnings, 'UnicodeClipboardFormat'); p = r.next; }
    }
    if (p + 4 <= b.length) { r = lpUnicode(b, p, warnings, 'UnicodeProgID'); out.progIdUnicode = r.str; }
  }
  return out;
}

/** Scan for URL / file / composite / script / SOAP monikers anywhere in a buffer. */
export function findMonikers(b) {
  const out = [];
  for (let i = 0; i + 16 <= b.length; i++) {
    if (b[i] === 0xE0 && matchAt(b, i, URL_MONIKER)) {
      const n = u32(b, i + 16);
      if (n >= 2 && n < 0x10000 && i + 20 + n <= b.length) {
        let s = utf16le(b, i + 20, i + 20 + n);
        const z = s.indexOf('\0'); if (z >= 0) s = s.slice(0, z);
        out.push({ type: 'URL moniker', offset: i, url: s });
        i += 19 + n;
      }
    } else if (b[i] === 0x03 && matchAt(b, i, FILE_MONIKER)) {
      // cAnti u16, ansiLength u32, ansiPath, endServer u16, versionNumber u16, reserved 16, ..., cbUnicodePathSize u32, ...
      const ansiLen = u32(b, i + 18);
      if (ansiLen > 0 && ansiLen < 0x8000 && i + 22 + ansiLen <= b.length) {
        let s = latin1(b, i + 22, i + 22 + ansiLen); const z = s.indexOf('\0'); if (z >= 0) s = s.slice(0, z);
        let uni = '';
        const q = i + 22 + ansiLen + 2 + 2 + 16 + 4;
        if (q + 4 <= b.length) {
          const cb = u32(b, q);
          if (cb >= 6 && cb < 0x10000 && q + 4 + cb <= b.length) {
            const cbu = u32(b, q + 4);
            if (cbu <= cb - 6) uni = utf16le(b, q + 10, q + 10 + cbu);
          }
        }
        out.push({ type: 'File moniker', offset: i, path: uni || s, ansiPath: s });
      }
    } else if (b[i] === 0x09 && matchAt(b, i, COMPOSITE_MONIKER)) out.push({ type: 'Composite moniker', offset: i });
    else if (b[i] === 0xC7 && matchAt(b, i, SOAP_MONIKER)) out.push({ type: 'SOAP moniker', offset: i });
    else if (b[i] === 0xD3 && matchAt(b, i, SCRIPT_MONIKER)) out.push({ type: 'Script moniker', offset: i });
  }
  return out;
}

export function parseOleStream(b) {
  const out = { warnings: [] };
  if (!b || b.length < 20) { out.warnings.push('\\x01Ole stream too short.'); return out; }
  out.version = u32(b, 0);
  out.flags = u32(b, 4);
  out.linked = !!(out.flags & 1);
  out.monikers = findMonikers(b);
  return out;
}

/** OLE 1.0 object (ObjectHeader + EmbeddedObject/LinkedObject), MS-OLEDS 2.2. */
export function parseOle1Object(b) {
  const warnings = [];
  const out = { warnings };
  if (!b || b.length < 12) { warnings.push('OLE 1.0 object too short.'); return out; }
  out.oleVersion = u32(b, 0);
  out.formatId = u32(b, 4);
  out.kind = out.formatId === 2 ? 'embedded' : out.formatId === 1 ? 'linked' : out.formatId === 5 ? 'presentation' : `format ${out.formatId}`;
  let p = 8;
  const lp = (label) => { const r = lpAnsi(b, p, warnings, label); p = r.next; return r.str; };
  out.className = lp('ClassName');
  out.topic = lp('TopicName');
  out.item = lp('ItemName');
  if (out.formatId === 2) {
    out.dataSize = u32(b, p); p += 4;
    if (out.dataSize > b.length - p) warnings.push(`Declared data size ${out.dataSize} exceeds the ${b.length - p} bytes available.`);
    out.data = b.subarray(p, Math.min(b.length, p + out.dataSize));
    out.extra = b.subarray(Math.min(b.length, p + out.dataSize));
  } else if (out.formatId === 1) {
    out.data = b.subarray(p);
  } else {
    warnings.push(`Unexpected OLE 1.0 format id ${out.formatId}.`);
    out.data = b.subarray(p);
  }
  return out;
}

/**
 * Walk a CFB and describe every storage that carries an embedded OLE object
 * (\x01Ole10Native, \x01CompObj, \x01Ole, ObjectPool children, MBD* storages, etc.).
 */
export function collectCfbObjects(cfb) {
  const out = [];
  if (!cfb || !cfb.ok) return out;
  const storages = [cfb.root, ...cfb.storages];
  for (const st of storages) {
    const kids = childrenOf(cfb, st);
    const byName = (n) => kids.find((k) => k.typeCode === 2 && k.name === n);
    const native = byName('\x01Ole10Native');
    const compObj = byName('\x01CompObj');
    const ole = byName('\x01Ole');
    const pkg = byName('Package');
    const contents = byName('CONTENTS') || byName('Contents');
    const equation = byName('Equation Native');
    if (!native && !compObj && !ole && !pkg && !equation) continue;
    // the main document's own CompObj at the root is not an embedded object
    const isRoot = st.id === 0;
    const o = { storage: st.path || '(root)', isRoot, clsid: st.clsid, clsidName: st.clsidName, streams: kids.map((k) => printableName(k.name)), warnings: [] };
    if (compObj) { const d = readStream(cfb, compObj); if (d) o.compObj = parseCompObj(d); }
    if (ole) {
      const d = readStream(cfb, ole);
      if (d) { o.oleStream = parseOleStream(d); }
    }
    if (native) {
      const d = readStream(cfb, native);
      if (d) { o.native = parseOle10Native(d); o.kind = 'OLE Package (Ole10Native)'; }
    }
    if (pkg) {
      const d = readStream(cfb, pkg);
      if (d) { o.packageStream = { size: d.length, hashes: hashes(d), magic: sniffMagic(d), data: d }; o.kind = o.kind || 'Package stream (embedded OOXML document)'; }
    }
    if (equation) {
      const d = readStream(cfb, equation);
      o.equation = { size: d ? d.length : 0 };
      o.kind = 'Equation Editor object';
      if (d && d.length >= 28) {
        // EQNOLEFILEHDR: cbHdr u16, version u32, cf u16, cbObject u32, ...; MTEF follows. Font name records with very long names are typical of the 2017 exploit.
        o.equation.headerSize = u16(d, 0);
        o.equation.mtefSize = u32(d, 8);
        o.equation.hashes = hashes(d);
      }
    }
    if (contents && !o.kind) o.kind = 'Embedded object with CONTENTS stream';
    if (!o.kind) o.kind = isRoot ? 'Document root' : (o.oleStream && o.oleStream.linked ? 'Linked OLE object' : 'Embedded OLE object');
    if (o.oleStream && o.oleStream.linked) o.linked = true;
    // nested OOXML or CFB payload carried in a stream of the object storage
    out.push(o);
  }
  return out;
}
