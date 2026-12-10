/**
 * Windows shortcut (.lnk, MS-SHLLINK) parser and triage (category 'document_analysis').
 */

import {
  inputBytes, safeReport, title, section, kv, hashes, sniffMagic, toDataUrl, latin1, utf16le,
  u16le, u32le, filetime, dosDateTime, guidLE, pushWarnings, pushFindings, printable, fmtSize,
} from './triageUtils.js';
import { guardOps } from './triageUtils.js';
import { identifyFile } from '../binary/fileIdentify.js';
import { trimEndNulOrWhitespace } from '../util/trimEnd.js';

const LINK_CLSID = '{00021401-0000-0000-C000-000000000046}';
const LINK_FLAGS = ['HasLinkTargetIDList', 'HasLinkInfo', 'HasName', 'HasRelativePath', 'HasWorkingDir', 'HasArguments', 'HasIconLocation', 'IsUnicode', 'ForceNoLinkInfo', 'HasExpString', 'RunInSeparateProcess', 'Unused1', 'HasDarwinID', 'RunAsUser', 'HasExpIcon', 'NoPidlAlias', 'Unused2', 'RunWithShimLayer', 'ForceNoLinkTrack', 'EnableTargetMetadata', 'DisableLinkPathTracking', 'DisableKnownFolderTracking', 'DisableKnownFolderAlias', 'AllowLinkToLink', 'UnaliasOnSave', 'PreferEnvironmentPath', 'KeepLocalIDListForUNCTarget'];
const FILE_ATTRS = { 0x1: 'READONLY', 0x2: 'HIDDEN', 0x4: 'SYSTEM', 0x8: 'VOLUME_LABEL', 0x10: 'DIRECTORY', 0x20: 'ARCHIVE', 0x40: 'DEVICE', 0x80: 'NORMAL', 0x100: 'TEMPORARY', 0x200: 'SPARSE_FILE', 0x400: 'REPARSE_POINT', 0x800: 'COMPRESSED', 0x1000: 'OFFLINE', 0x2000: 'NOT_CONTENT_INDEXED', 0x4000: 'ENCRYPTED' };
const SHOW_CMD = { 1: 'SW_SHOWNORMAL', 3: 'SW_SHOWMAXIMIZED', 7: 'SW_SHOWMINNOACTIVE' };
const DRIVE_TYPES = ['DRIVE_UNKNOWN', 'DRIVE_NO_ROOT_DIR', 'DRIVE_REMOVABLE', 'DRIVE_FIXED', 'DRIVE_REMOTE', 'DRIVE_CDROM', 'DRIVE_RAMDISK'];
const KNOWN_CLSID = {
  '{20D04FE0-3AEA-1069-A2D8-08002B30309D}': 'My Computer', '{450D8FBA-AD25-11D0-98A8-0800361B1103}': 'My Documents', '{208D2C60-3AEA-1069-A2D7-08002B30309D}': 'Network Places',
  '{645FF040-5081-101B-9F08-00AA002F954E}': 'Recycle Bin', '{21EC2020-3AEA-1069-A2DD-08002B30309D}': 'Control Panel', '{26EE0668-A00A-44D7-9371-BEB064C98683}': 'Control Panel (category)',
  '{59031A47-3F72-44A7-89C5-5595FE6B30EE}': 'User profile folder', '{F02C1A0D-BE21-4350-88B0-7367FC96EF3C}': 'Network', '{871C5380-42A0-1069-A2EA-08002B30309D}': 'Internet Explorer',
  '{031E4825-7B94-4DC3-B131-E946B44C8DD5}': 'Libraries', '{B4BFCC3A-DB2C-424C-B029-7FE99A87C641}': 'Desktop', '{D3162B92-9365-467A-956B-92703ACA08AF}': 'Documents', '{088E3905-0323-4B02-9826-5D99428E115F}': 'Downloads',
  '{679F85CB-0220-4080-B29B-5540CC05AAB6}': 'Quick access', '{F3364BA0-65B9-11CE-A9BA-00AA004AE837}': 'Shell file system folder',
};
const KNOWN_FOLDERS = {
  '{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}': 'System32', '{F38BF404-1D43-42F2-9305-67DE0B28FC23}': 'Windows', '{905E63B6-C1BF-494E-B29C-65B732D3D21A}': 'Program Files', '{7C5A40EF-A0FB-4BFC-874A-C0F2E0B9FA8E}': 'Program Files (x86)',
  '{B4BFCC3A-DB2C-424C-B029-7FE99A87C641}': 'Desktop', '{FDD39AD0-238F-46AF-ADB4-6C85480369C7}': 'Documents', '{374DE290-123F-4565-9164-39C4925E467B}': 'Downloads', '{3EB685DB-65F9-4CF6-A03A-E3EF65729F3D}': 'Roaming AppData',
  '{F1B32785-6FBA-4FCF-9D55-7B8E7F157091}': 'Local AppData', '{A520A1A4-1780-4FF6-BD18-167343C5AF16}': 'LocalLow AppData', '{D65231B0-B2F1-4857-A4CE-A8E7C6EA7D27}': 'SysWOW64', '{62AB5D82-FDC1-4DC3-A9DD-070D1D495D97}': 'ProgramData',
  '{5E6C858F-0E22-4760-9AFE-EA3317B67173}': 'User profile', '{625B53C3-AB48-4EC1-BA1F-A1EF4146FC19}': 'Start Menu', '{B97D20BB-F46A-4C97-BA10-5E3608430854}': 'Startup', '{0139D44E-6AFE-49F2-8690-3DAFCAE6FFB8}': 'Common Programs',
};
const SPECIAL_FOLDERS = { 0: 'Desktop', 2: 'Programs', 5: 'Personal (Documents)', 7: 'Startup', 0x1a: 'AppData', 0x1c: 'Local AppData', 0x23: 'Common AppData', 0x24: 'Windows', 0x25: 'System', 0x26: 'Program Files', 0x29: 'SysWOW64', 0x2a: 'Program Files (x86)' };
const PROP_NAMES = {
  '{B725F130-47EF-101A-A5F1-02608C9EEBAC}': { 4: 'System.ItemTypeText', 10: 'System.ItemNameDisplay', 12: 'System.Size', 13: 'System.FileAttributes', 14: 'System.DateModified', 15: 'System.DateCreated', 16: 'System.DateAccessed' },
  '{28636AA6-953D-11D2-B5D6-00C04FD918D0}': { 30: 'System.ParsingPath', 5: 'System.ComputerName' },
  '{46588AE2-4CBC-4338-BBFC-139326986DCE}': { 4: 'System.SID' },
  '{9F4C2855-9F79-4B39-A8D0-E1D42DE1D5F3}': { 5: 'System.AppUserModel.ID', 2: 'System.AppUserModel.RelaunchCommand', 3: 'System.AppUserModel.RelaunchIconResource', 4: 'System.AppUserModel.RelaunchDisplayNameResource' },
  '{446D16B1-8DAD-4870-A748-402EA43D788C}': { 100: 'System.ThumbnailCacheId', 104: 'System.VolumeId' },
  '{F29F85E0-4FF9-1068-AB91-08002B27B3D9}': { 2: 'System.Title', 4: 'System.Author', 5: 'System.Keywords', 6: 'System.Comment' },
  '{DABD30ED-0043-4789-A7F8-D013A4736622}': { 100: 'System.ItemFolderPathDisplayNarrow' },
  '{E3E0584C-B788-4A5A-BB20-7F5A44C9ACDD}': { 6: 'System.ItemFolderPathDisplay', 7: 'System.ItemPathDisplay' },
};
export const LOLBINS = ['powershell.exe', 'pwsh.exe', 'cmd.exe', 'mshta.exe', 'wscript.exe', 'cscript.exe', 'rundll32.exe', 'regsvr32.exe', 'certutil.exe', 'bitsadmin.exe', 'msiexec.exe', 'forfiles.exe', 'conhost.exe', 'curl.exe', 'schtasks.exe', 'wmic.exe', 'installutil.exe', 'regasm.exe', 'regsvcs.exe', 'msbuild.exe', 'cmstp.exe', 'odbcconf.exe', 'hh.exe', 'pcalua.exe', 'scriptrunner.exe', 'msdt.exe', 'control.exe', 'bash.exe', 'wsl.exe', 'finger.exe', 'ftp.exe', 'expand.exe', 'extrac32.exe', 'esentutl.exe', 'mavinject.exe', 'syncappvpublishingserver.exe', 'explorer.exe', 'reg.exe', 'net.exe', 'tar.exe', 'diskshadow.exe', 'cmdl32.exe', 'msxsl.exe', 'xwizard.exe', 'ie4uinit.exe', 'infdefaultinstall.exe'];

function rdStr(b, o, unicode, maxBytes) {
  if (unicode) return utf16le(b, o, Math.min(b.length, o + (maxBytes || 4096)), true);
  let s = '';
  for (let i = o; i < b.length && i < o + (maxBytes || 4096); i++) { if (!b[i]) break; s += String.fromCharCode(b[i]); }
  return s;
}

// ---------------------------------------------------------------------------
// shell item ID list
// ---------------------------------------------------------------------------
function parseShellItem(it) {
  const t = it[2] || 0;
  const r = { typeByte: '0x' + t.toString(16).padStart(2, '0'), size: it.length };
  if (it.length < 3) return { ...r, kind: 'empty' };
  if (t === 0x1f) { const g = guidLE(it, 4); return { ...r, kind: 'root folder', guid: g, name: KNOWN_CLSID[g] || g, sortIndex: it[3] }; }
  if ((t & 0x70) === 0x20) {
    if (t === 0x2e || t === 0x2f && it.length >= 20 && !/^[A-Za-z]:/.test(latin1(it, 3, 5))) { if (it.length >= 20 && t === 0x2e) { const g = guidLE(it, 4); return { ...r, kind: 'volume (GUID)', guid: g, name: KNOWN_CLSID[g] || g }; } }
    return { ...r, kind: 'volume', name: rdStr(it, 3, false, 20) };
  }
  if ((t & 0x70) === 0x30) {
    const unicodeShort = !!(t & 0x04);
    const fileSize = u32le(it, 4);
    const mod = dosDateTime(u16le(it, 8), u16le(it, 10));
    const attrs = u16le(it, 12);
    let p = 14;
    let shortName;
    if (unicodeShort) { shortName = utf16le(it, p, it.length, true); p += (shortName.length + 1) * 2; } else { shortName = rdStr(it, p, false, it.length - p); p += shortName.length + 1; if (p % 2) p++; }
    let longName = '', ext = null;
    // extension block BEEF0004
    for (let q = p; q + 8 <= it.length; q += 2) {
      if (u32le(it, q + 4) === 0xbeef0004) {
        const ver = u16le(it, q + 2);
        ext = { version: ver, created: dosDateTime(u16le(it, q + 8), u16le(it, q + 10)), accessed: dosDateTime(u16le(it, q + 12), u16le(it, q + 14)) };
        let off = q + 18;
        if (ver >= 7) { ext.mftEntry = u32le(it, q + 20) + (u16le(it, q + 24) * 0x100000000); ext.mftSequence = u16le(it, q + 26); off = q + 36; }
        if (ver >= 3) off += 2;
        if (ver >= 9) off += 4;
        if (ver >= 8) off += 4;
        longName = utf16le(it, off, it.length, true);
        break;
      }
    }
    const kind = t & 0x01 ? 'directory' : t & 0x02 ? 'file' : 'file entry';
    return { ...r, kind, name: longName || shortName, shortName, fileSize, modified: mod, attributes: attrs, extension: ext };
  }
  if ((t & 0x70) === 0x40) return { ...r, kind: 'network location', name: rdStr(it, 5, false, it.length - 5) };
  if (t === 0x61) return { ...r, kind: 'URI', name: rdStr(it, 0x22 < it.length ? 0x22 : 4, !!(it[3] & 0x80), it.length) };
  if (t === 0x71) return { ...r, kind: 'control panel item', guid: guidLE(it, 14), name: guidLE(it, 14) };
  if (t === 0x74) {
    // delegate item (users files folder) holds an embedded file entry at offset 6
    const inner = it.subarray(6);
    const sub = inner.length > 4 ? parseShellItem(Uint8Array.from([inner.length & 255, inner.length >> 8, ...inner.subarray(2)])) : null;
    return { ...r, kind: 'delegate item', name: sub && sub.name ? sub.name : '(delegate)' };
  }
  return { ...r, kind: 'unknown shell item', name: '' };
}

function parseIdList(b, o, end, warnings) {
  const items = [];
  let p = o, guard = 0;
  while (p + 2 <= end && guard++ < 4096) {
    const sz = u16le(b, p);
    if (sz === 0) break;
    if (sz < 2 || p + sz > end) { warnings.push('ID list item at ' + p + ' has an invalid size ' + sz); break; }
    items.push({ offset: p, ...parseShellItem(b.subarray(p, p + sz)) });
    p += sz;
  }
  // render a path
  const parts = [];
  for (const it of items) {
    if (it.kind === 'root folder') { if (it.name !== 'My Computer') parts.push(it.name); continue; }
    if (it.kind === 'volume') { parts.push(it.name.replace(/\\$/, '')); continue; }
    if (it.name) parts.push(it.name);
  }
  return { items, path: parts.join('\\') };
}

// ---------------------------------------------------------------------------
// extra data blocks
// ---------------------------------------------------------------------------
function uuidV1(b, o) {
  const g = guidLE(b, o);
  const timeLow = u32le(b, o), timeMid = u16le(b, o + 4), timeHi = u16le(b, o + 6);
  const version = timeHi >> 12;
  const res = { guid: g, version };
  if (version === 1) {
    const ts = (BigInt(timeHi & 0x0fff) << 48n) | (BigInt(timeMid) << 32n) | BigInt(timeLow);
    const ms = Number((ts - 0x01b21dd213814000n) / 10000n);
    const d = new Date(ms);
    res.timestamp = isNaN(d.getTime()) ? null : d.toISOString();
    res.clockSequence = ((b[o + 8] & 0x3f) << 8) | b[o + 9];
    res.mac = Array.from(b.subarray(o + 10, o + 16)).map((x) => x.toString(16).padStart(2, '0')).join(':');
  }
  return res;
}

function parseTypedValue(b, p, end) {
  const vt = u16le(b, p);
  const q = p + 4;
  switch (vt) {
    case 0x1f: { const n = u32le(b, q); return { vt: 'VT_LPWSTR', value: utf16le(b, q + 4, Math.min(end, q + 4 + n * 2), true) }; }
    case 0x1e: { const n = u32le(b, q); return { vt: 'VT_LPSTR', value: rdStr(b, q + 4, false, n) }; }
    case 0x08: { const n = u32le(b, q); return { vt: 'VT_BSTR', value: utf16le(b, q + 4, Math.min(end, q + 4 + n), true) }; }
    case 0x13: return { vt: 'VT_UI4', value: u32le(b, q) };
    case 0x03: return { vt: 'VT_I4', value: u32le(b, q) | 0 };
    case 0x12: return { vt: 'VT_UI2', value: u16le(b, q) };
    case 0x02: return { vt: 'VT_I2', value: (u16le(b, q) << 16) >> 16 };
    case 0x0b: return { vt: 'VT_BOOL', value: u16le(b, q) ? 'true' : 'false' };
    case 0x15: case 0x14: return { vt: vt === 0x15 ? 'VT_UI8' : 'VT_I8', value: String(u32le(b, q) + u32le(b, q + 4) * 0x100000000) };
    case 0x40: return { vt: 'VT_FILETIME', value: filetime(b, q) || '(zero)' };
    case 0x48: return { vt: 'VT_CLSID', value: guidLE(b, q) };
    case 0x41: { const n = u32le(b, q); return { vt: 'VT_BLOB', value: n + ' bytes' }; }
    default: return { vt: '0x' + vt.toString(16), value: '(not decoded)' };
  }
}

function parsePropertyStore(b, o, end, warnings) {
  const out = [];
  let p = o, guard = 0;
  while (p + 4 <= end && guard++ < 1024) {
    const size = u32le(b, p);
    if (size === 0) break;
    if (size < 24 || p + size > end) { warnings.push('property storage at ' + p + ' has an invalid size ' + size); break; }
    const fmt = guidLE(b, p + 8);
    let q = p + 24, g2 = 0;
    const named = fmt === '{D5CDD505-2E9C-101B-9397-08002B2CF9AE}';
    while (q + 4 <= p + size && g2++ < 4096) {
      const vs = u32le(b, q);
      if (vs === 0) break;
      if (vs < 9 || q + vs > p + size) { warnings.push('property value at ' + q + ' has an invalid size'); break; }
      let name, valOff;
      if (named) { const ns = u32le(b, q + 4); name = utf16le(b, q + 9, q + 9 + ns, true); valOff = q + 9 + ns; } else { const id = u32le(b, q + 4); name = (PROP_NAMES[fmt] && PROP_NAMES[fmt][id]) || fmt + ' / ' + id; valOff = q + 9; }
      const v = parseTypedValue(b, valOff, q + vs);
      out.push({ formatId: fmt, name, type: v.vt, value: v.value });
      q += vs;
    }
    p += size;
  }
  return out;
}

const BLOCK_NAMES = { 0xa0000001: 'EnvironmentVariableDataBlock', 0xa0000002: 'ConsoleDataBlock', 0xa0000003: 'TrackerDataBlock', 0xa0000004: 'ConsoleFEDataBlock', 0xa0000005: 'SpecialFolderDataBlock', 0xa0000006: 'DarwinDataBlock', 0xa0000007: 'IconEnvironmentDataBlock', 0xa0000008: 'ShimDataBlock', 0xa0000009: 'PropertyStoreDataBlock', 0xa000000b: 'KnownFolderDataBlock', 0xa000000c: 'VistaAndAboveIDListDataBlock' };

function parseExtraBlock(b, p, size, sig, warnings) {
  const blk = { offset: p, size, signature: '0x' + sig.toString(16).toUpperCase(), name: BLOCK_NAMES[sig] || 'unknown block', fields: {} };
  const f = blk.fields;
  const end = p + size;
  switch (sig) {
    case 0xa0000001: case 0xa0000006: case 0xa0000007:
      f.ansi = rdStr(b, p + 8, false, 260); f.unicode = utf16le(b, p + 268, Math.min(end, p + 788), true); break;
    case 0xa0000002: {
      f.fillAttributes = '0x' + u16le(b, p + 8).toString(16); f.popupFillAttributes = '0x' + u16le(b, p + 10).toString(16);
      f.screenBuffer = u16le(b, p + 12) + 'x' + u16le(b, p + 14); f.windowSize = u16le(b, p + 16) + 'x' + u16le(b, p + 18); f.windowOrigin = u16le(b, p + 20) + ',' + u16le(b, p + 22);
      f.fontSize = u32le(b, p + 32); f.fontFamily = '0x' + u32le(b, p + 36).toString(16); f.fontWeight = u32le(b, p + 40); f.faceName = utf16le(b, p + 44, p + 108, true);
      f.cursorSize = u32le(b, p + 108); f.fullScreen = u32le(b, p + 112); f.quickEdit = u32le(b, p + 116); f.insertMode = u32le(b, p + 120); f.autoPosition = u32le(b, p + 124);
      f.historyBufferSize = u32le(b, p + 128); f.numberOfHistoryBuffers = u32le(b, p + 132); f.historyNoDup = u32le(b, p + 136);
      break;
    }
    case 0xa0000003: {
      f.length = u32le(b, p + 8); f.version = u32le(b, p + 12); f.machineId = rdStr(b, p + 16, false, 16);
      f.droidVolume = uuidV1(b, p + 32); f.droidFile = uuidV1(b, p + 48); f.birthDroidVolume = uuidV1(b, p + 64); f.birthDroidFile = uuidV1(b, p + 80);
      break;
    }
    case 0xa0000004: f.codePage = u32le(b, p + 8); break;
    case 0xa0000005: { const id = u32le(b, p + 8); f.specialFolderId = id + (SPECIAL_FOLDERS[id] ? ' (' + SPECIAL_FOLDERS[id] + ')' : ''); f.offset = u32le(b, p + 12); break; }
    case 0xa000000b: { const g = guidLE(b, p + 8); f.knownFolderId = g + (KNOWN_FOLDERS[g] ? ' (' + KNOWN_FOLDERS[g] + ')' : ''); f.offset = u32le(b, p + 24); break; }
    case 0xa0000008: f.layerName = utf16le(b, p + 8, end, true); break;
    case 0xa0000009: f.properties = parsePropertyStore(b, p + 8, end, warnings); break;
    case 0xa000000c: { const r = parseIdList(b, p + 8, end, warnings); f.path = r.path; f.items = r.items.length; break; }
    default: break;
  }
  return blk;
}

// ---------------------------------------------------------------------------
// main parser
// ---------------------------------------------------------------------------
export function parseLnk(bytes) {
  const b = bytes;
  const warnings = [];
  if (b.length < 0x4c || u32le(b, 0) !== 0x4c) return { error: 'not a Windows shortcut: header size is not 0x4C' };
  const clsid = guidLE(b, 4);
  if (clsid !== LINK_CLSID) warnings.push('unexpected link CLSID ' + clsid);
  const flags = u32le(b, 0x14);
  const attrs = u32le(b, 0x18);
  const hk = u16le(b, 0x40);
  const hkMods = [];
  if ((hk >> 8) & 1) hkMods.push('SHIFT'); if ((hk >> 8) & 2) hkMods.push('CTRL'); if ((hk >> 8) & 4) hkMods.push('ALT');
  const key = hk & 0xff;
  const keyName = key === 0 ? '' : (key >= 0x30 && key <= 0x5a) ? String.fromCharCode(key) : (key >= 0x70 && key <= 0x87) ? 'F' + (key - 0x6f) : key === 0x90 ? 'NUM LOCK' : key === 0x91 ? 'SCROLL LOCK' : '0x' + key.toString(16);
  const header = {
    clsid, flags, flagNames: LINK_FLAGS.filter((_, i) => (flags >>> i) & 1), fileAttributes: attrs,
    fileAttributeNames: Object.entries(FILE_ATTRS).filter(([bit]) => attrs & +bit).map(([, n]) => n),
    created: filetime(b, 0x1c), accessed: filetime(b, 0x24), modified: filetime(b, 0x2c), fileSize: u32le(b, 0x34),
    iconIndex: u32le(b, 0x38) | 0, showCommand: u32le(b, 0x3c), showCommandName: SHOW_CMD[u32le(b, 0x3c)] || 'SW_SHOWNORMAL (non-standard value ' + u32le(b, 0x3c) + ')',
    hotKey: hk ? hkMods.concat(keyName ? [keyName] : []).join('+') : '(none)',
  };
  const res = { header, idList: null, linkInfo: null, strings: {}, extraBlocks: [], appended: null, warnings };
  let p = 0x4c;
  if (flags & 1) {
    const sz = u16le(b, p);
    if (p + 2 + sz > b.length) warnings.push('ID list runs past the end of the file');
    res.idList = { offset: p, size: sz, ...parseIdList(b, p + 2, Math.min(b.length, p + 2 + sz), warnings) };
    p += 2 + sz;
  }
  if ((flags & 2) && !(flags & 0x100)) {
    const lsz = u32le(b, p), hsz = u32le(b, p + 4), lf = u32le(b, p + 8);
    const li = { offset: p, size: lsz, headerSize: hsz, flags: lf, flagNames: [] };
    if (lf & 1) li.flagNames.push('VolumeIDAndLocalBasePath'); if (lf & 2) li.flagNames.push('CommonNetworkRelativeLinkAndPathSuffix');
    if (lsz < 0x1c || p + lsz > b.length) warnings.push('LinkInfo size ' + lsz + ' is invalid');
    const end = Math.min(b.length, p + lsz);
    const volOff = u32le(b, p + 12), lbpOff = u32le(b, p + 16), cnrlOff = u32le(b, p + 20), cpsOff = u32le(b, p + 24);
    if (lf & 1 && volOff) {
      const v = p + volOff;
      const dt = u32le(b, v + 4);
      const labOff = u32le(b, v + 12);
      li.volume = { driveType: DRIVE_TYPES[dt] || 'type ' + dt, serial: u32le(b, v + 8).toString(16).toUpperCase().padStart(8, '0').replace(/(.{4})/, '$1-'), label: labOff === 0x14 ? utf16le(b, v + u32le(b, v + 16), end, true) : rdStr(b, v + labOff, false, end - v - labOff) };
    }
    if (lf & 1 && lbpOff) li.localBasePath = rdStr(b, p + lbpOff, false, end - p - lbpOff);
    if (hsz >= 0x24) {
      const u1 = u32le(b, p + 28), u2 = u32le(b, p + 32);
      if (u1 && lf & 1) li.localBasePathUnicode = utf16le(b, p + u1, end, true);
      if (u2) li.commonPathSuffixUnicode = utf16le(b, p + u2, end, true);
    }
    if (lf & 2 && cnrlOff) {
      const c = p + cnrlOff;
      const cf = u32le(b, c + 4), nno = u32le(b, c + 8), dno = u32le(b, c + 12), npt = u32le(b, c + 16);
      li.network = { flags: cf, netName: rdStr(b, c + nno, false, end - c - nno), deviceName: cf & 1 && dno ? rdStr(b, c + dno, false, end - c - dno) : '', providerType: cf & 2 ? '0x' + npt.toString(16).toUpperCase() : '' };
      if (nno > 0x14) { const nu = u32le(b, c + 20), du = u32le(b, c + 24); if (nu) li.network.netNameUnicode = utf16le(b, c + nu, end, true); if (du) li.network.deviceNameUnicode = utf16le(b, c + du, end, true); }
    }
    if (cpsOff) li.commonPathSuffix = rdStr(b, p + cpsOff, false, end - p - cpsOff);
    res.linkInfo = li;
    p += lsz || 4;
  }
  const unicode = !!(flags & 0x80);
  const strDefs = [[4, 'name'], [8, 'relativePath'], [0x10, 'workingDir'], [0x20, 'arguments'], [0x40, 'iconLocation']];
  for (const [bit, nm] of strDefs) {
    if (!(flags & bit)) continue;
    const n = u16le(b, p);
    const bytesLen = unicode ? n * 2 : n;
    if (p + 2 + bytesLen > b.length) warnings.push('string ' + nm + ' runs past the end of the file');
    res.strings[nm] = unicode ? utf16le(b, p + 2, Math.min(b.length, p + 2 + bytesLen)) : latin1(b, p + 2, Math.min(b.length, p + 2 + bytesLen));
    p += 2 + bytesLen;
  }
  // extra data
  let guard = 0, terminated = false;
  while (p + 4 <= b.length && guard++ < 1024) {
    const size = u32le(b, p);
    if (size < 4) { p += 4; terminated = true; break; }
    if (size < 8 || p + size > b.length) { warnings.push('extra data block at ' + p + ' has an invalid size ' + size); break; }
    const sig = u32le(b, p + 4);
    res.extraBlocks.push(parseExtraBlock(b, p, size, sig, warnings));
    p += size;
  }
  if (!terminated && p < b.length) warnings.push('extra data is not properly terminated');
  res.endOffset = p;
  if (p < b.length) {
    const tail = b.subarray(p);
    res.appended = { offset: p, size: tail.length, magic: sniffMagic(tail), ...hashes(tail), data: tail, identified: identifyAppended(tail) };
  }
  res.argumentPadding = paddingOf(res.strings.arguments);
  res.decodedCommands = decodePowerShell(res.strings.arguments || '');
  // effective target
  const env = res.extraBlocks.find((x) => x.signature === '0xA0000001');
  res.target = (res.linkInfo && (res.linkInfo.localBasePathUnicode || res.linkInfo.localBasePath) ? (res.linkInfo.localBasePathUnicode || res.linkInfo.localBasePath) + (res.linkInfo.commonPathSuffixUnicode || res.linkInfo.commonPathSuffix || '') : '') ||
    (res.linkInfo && res.linkInfo.network ? (res.linkInfo.network.netNameUnicode || res.linkInfo.network.netName) + '\\' + (res.linkInfo.commonPathSuffix || '') : '') ||
    (res.idList && res.idList.path) || (env && (env.fields.unicode || env.fields.ansi)) || res.strings.relativePath || '';
  res.findings = lnkFindings(res);
  return res;
}

/** Leading whitespace of the arguments: { count, spaces, tabs, lineBreaks, other, trimmed } or null. */
function paddingOf(args) {
  if (typeof args !== 'string') return null;
  const m = /^[\s\u0000]*/.exec(args)[0];
  const inner = /\s{16,}/.exec(args.slice(m.length));
  const r = { count: m.length, spaces: 0, tabs: 0, lineBreaks: 0, other: 0, trimmed: trimEndNulOrWhitespace(args.slice(m.length)), innerRun: inner ? inner[0].length : 0 };
  for (const c of m) { if (c === ' ') r.spaces++; else if (c === '\t') r.tabs++; else if (c === '\r' || c === '\n') r.lineBreaks++; else r.other++; }
  return r;
}
function describePadding(pd) {
  const parts = [];
  if (pd.spaces) parts.push(pd.spaces + ' space' + (pd.spaces === 1 ? '' : 's'));
  if (pd.tabs) parts.push(pd.tabs + ' tab' + (pd.tabs === 1 ? '' : 's'));
  if (pd.lineBreaks) parts.push(pd.lineBreaks + ' line break' + (pd.lineBreaks === 1 ? '' : 's'));
  if (pd.other) parts.push(pd.other + ' other whitespace / NUL');
  return parts.join(', ');
}

/** PowerShell -EncodedCommand payloads (base64 of UTF-16LE) in the arguments. */
function decodePowerShell(args) {
  const out = [];
  const re = /(?:^|\s)[-\/](e|ec|en|enc|enco|encod|encode|encoded|encodedc\w*|encodedcommand)\s+["']?([A-Za-z0-9+\/]{8,}={0,2})/gi;
  let m;
  while ((m = re.exec(args))) {
    const b64 = m[2];
    let bin;
    try { bin = typeof atob === 'function' ? atob(b64.padEnd(Math.ceil(b64.length / 4) * 4, '=')) : Buffer.from(b64, 'base64').toString('latin1'); } catch { continue; }
    let script = '';
    for (let i = 0; i + 1 < bin.length; i += 2) script += String.fromCharCode(bin.charCodeAt(i) | (bin.charCodeAt(i + 1) << 8));
    const printableShare = script.length ? [...script].filter((c) => c >= ' ' || c === '\n' || c === '\r' || c === '\t').length / script.length : 0;
    out.push({ switch: '-' + m[1], base64: b64, script, plausible: printableShare > 0.9 });
  }
  return out;
}

/** Identify appended data: try base64 first (text payloads), then the raw bytes. */
function identifyAppended(tail) {
  const txt = latin1(tail, 0, tail.length);
  const compact = txt.replace(/[\s\u0000]+/g, '');
  const out = { raw: null, base64: null };
  try { const r = identifyFile(tail); out.raw = { type: r.type, family: r.family, id: r.id }; } catch { /* ignore */ }
  if (compact.length >= 16 && /^[A-Za-z0-9+\/]+={0,2}$/.test(compact)) {
    try {
      const bin = typeof atob === 'function' ? atob(compact.padEnd(Math.ceil(compact.length / 4) * 4, '=')) : Buffer.from(compact, 'base64').toString('latin1');
      const dec = new Uint8Array(bin.length);
      for (let i = 0; i < bin.length; i++) dec[i] = bin.charCodeAt(i);
      const r = identifyFile(dec);
      out.base64 = { type: r.type, family: r.family, id: r.id, size: dec.length, ...hashes(dec) };
    } catch { /* not base64 after all */ }
  }
  return out;
}

function lnkFindings(res) {
  const F = [];
  const tgt = String(res.target || '').toLowerCase();
  const base = tgt.split(/[\\/]/).pop();
  const env = res.extraBlocks.find((x) => x.signature === '0xA0000001');
  const envT = env ? String(env.fields.unicode || env.fields.ansi).toLowerCase() : '';
  const allTargets = [tgt, envT, String(res.strings.relativePath || '').toLowerCase()];
  const lol = LOLBINS.find((x) => allTargets.some((t) => t.endsWith('\\' + x) || t === x || t.endsWith('/' + x)));
  const args = res.strings.arguments || '';
  if (lol) F.push({ severity: ['cmd.exe', 'explorer.exe', 'control.exe'].includes(lol) && !args ? 'medium' : 'high', message: 'target is a script host / LOLBin: ' + lol });
  if (/\.(js|jse|vbs|vbe|wsf|hta|ps1|bat|cmd|scr|dll|cpl)$/.test(base)) F.push({ severity: 'high', message: 'target is a script or loadable file: ' + base });
  if (args.length > 260) F.push({ severity: 'high', message: 'very long command-line arguments (' + args.length + ' characters)' });
  const lead = /^[\s\u0000]*/.exec(args)[0].length;
  if (lead >= 20) F.push({ severity: 'high', message: 'arguments start with ' + lead + ' whitespace characters (hides the command in the properties dialog)' });
  else if (/\s{40,}/.test(args)) F.push({ severity: 'medium', message: 'arguments contain long whitespace padding' });
  const al = args.toLowerCase();
  if (/(-enc|-e\s|-encodedcommand|frombase64string|iex|invoke-expression|downloadstring|downloadfile|invoke-webrequest|iwr |start-bitstransfer|-w(indowstyle)?\s+h(idden)?|-nop|bypass)/.test(al)) F.push({ severity: 'high', message: 'arguments contain PowerShell download / execution / evasion switches' });
  if (/https?:\/\/|\\\\[a-z0-9.-]+\\/i.test(args)) F.push({ severity: 'high', message: 'arguments reference a URL or UNC path' });
  if (/(mshta|rundll32|regsvr32|certutil|bitsadmin|curl|wget|javascript:|vbscript:)/.test(al)) F.push({ severity: 'high', message: 'arguments invoke a secondary LOLBin or script protocol' });
  const icon = String(res.strings.iconLocation || '').toLowerCase();
  if (icon && (lol || /\.(exe|js|vbs|hta|ps1|bat|cmd)$/.test(base))) {
    if (/\.(pdf|docx?|xlsx?|pptx?|txt|jpg|png|rtf)$/.test(icon) || /(shell32\.dll|imageres\.dll|moricons\.dll)/.test(icon) || /edge|acro|winword|excel|chrome|firefox/.test(icon)) F.push({ severity: 'high', message: 'icon location disguises the target: ' + res.strings.iconLocation + ' (index ' + res.header.iconIndex + ')' });
  }
  if (res.strings.name && /\.(pdf|docx?|xlsx?|jpg|png|txt)/i.test(res.strings.name) && lol) F.push({ severity: 'medium', message: 'description pretends to be a document: ' + res.strings.name });
  if (res.header.showCommand === 7) F.push({ severity: 'medium', message: 'window starts minimised without focus (SW_SHOWMINNOACTIVE)' });
  if (res.appended && res.appended.size > 0) {
    const id = res.appended.identified || {};
    const what = id.base64 ? 'base64-encoded ' + id.base64.type + ' (' + id.base64.size + ' bytes decoded)' : (id.raw ? id.raw.type : res.appended.magic.label);
    const exe = id.base64 ? /executable|pe|elf|mach/i.test(id.base64.family + ' ' + id.base64.id) : id.raw && /executable/i.test(id.raw.family);
    F.push({ severity: res.appended.size > 64 || exe ? 'high' : 'medium', message: res.appended.size + ' bytes appended after the shortcut structure: ' + what });
  }
  for (const d of res.decodedCommands || []) F.push({ severity: 'high', message: 'PowerShell ' + d.switch + ' payload decoded' + (d.plausible ? '' : ' (not clean UTF-16LE text, shown as decoded)') + ': ' + printable(d.script) });
  if (res.header.fileSize === 0 && !res.idList && !res.linkInfo && env) F.push({ severity: 'low', message: 'target only defined through an environment variable path' });
  const tr = res.extraBlocks.find((x) => x.signature === '0xA0000003');
  if (tr) F.push({ severity: 'info', message: 'creator machine NetBIOS name: ' + tr.fields.machineId + (tr.fields.droidFile.mac ? ', MAC ' + tr.fields.droidFile.mac : '') });
  return F;
}

// ---------------------------------------------------------------------------
// report
// ---------------------------------------------------------------------------
export function lnkParse(input, lnkExtractAppended) {
  return safeReport(() => {
    const r = inputBytes(input); if (r.error) return r.error;
    const res = parseLnk(r.bytes);
    if (res.error) return 'Error: ' + res.error;
    if (lnkExtractAppended === true || lnkExtractAppended === 'true') {
      if (!res.appended) return 'Error: no data is appended after the shortcut structure.';
      return toDataUrl(res.appended.data, res.appended.magic.mime);
    }
    const h = res.header;
    const L = [];
    title(L, 'Windows Shortcut (LNK)');
    kv(L, 'Target', printable(res.target) || '(not resolved)');
    const pd = res.argumentPadding;
    if (res.strings.arguments !== undefined) {
      if (pd && pd.count >= 8) kv(L, 'Arguments', printable(pd.trimmed) + '  (arguments padded with ' + pd.count + ' leading whitespace characters: ' + describePadding(pd) + '; raw value in the last section)');
      else kv(L, 'Arguments', printable(res.strings.arguments));
    }
    pushFindings(L, res.findings);
    if ((res.decodedCommands || []).length) {
      section(L, 'Decoded PowerShell commands');
      for (const d of res.decodedCommands) { L.push('  ' + d.switch + ' ' + d.base64.length + ' base64 characters ->'); L.push(d.script); }
    }
    section(L, 'Header');
    kv(L, '  Link flags', '0x' + h.flags.toString(16).padStart(8, '0') + '  ' + h.flagNames.join(', '));
    kv(L, '  File attributes', '0x' + h.fileAttributes.toString(16).padStart(8, '0') + '  ' + (h.fileAttributeNames.join(', ') || '(none)'));
    kv(L, '  Created', h.created || '(not set)');
    kv(L, '  Accessed', h.accessed || '(not set)');
    kv(L, '  Modified', h.modified || '(not set)');
    kv(L, '  Target file size', String(h.fileSize));
    kv(L, '  Icon index', String(h.iconIndex));
    kv(L, '  Show command', h.showCommandName);
    kv(L, '  Hot key', h.hotKey);
    if (res.idList) {
      section(L, 'Target ID list (' + res.idList.items.length + ' items)');
      kv(L, '  Rendered path', printable(res.idList.path) || '(none)');
      for (const it of res.idList.items) {
        let line = '  [' + it.typeByte + '] ' + it.kind + ': ' + printable(it.name || '');
        if (it.shortName && it.shortName !== it.name) line += '  (8.3: ' + it.shortName + ')';
        if (it.fileSize) line += '  size ' + it.fileSize;
        if (it.modified && it.kind !== 'root folder' && (it.kind === 'file' || it.kind === 'directory' || it.kind === 'file entry')) line += '  modified ' + it.modified;
        if (it.extension) line += '  created ' + it.extension.created + (it.extension.mftEntry !== undefined ? '  MFT ' + it.extension.mftEntry + '/' + it.extension.mftSequence : '');
        L.push(line);
      }
    }
    if (res.linkInfo) {
      const li = res.linkInfo;
      section(L, 'Link info');
      kv(L, '  Flags', li.flagNames.join(', ') || '(none)');
      if (li.volume) { kv(L, '  Drive type', li.volume.driveType); kv(L, '  Volume serial', li.volume.serial); kv(L, '  Volume label', printable(li.volume.label)); }
      if (li.localBasePath !== undefined) kv(L, '  Local base path', printable(li.localBasePath));
      if (li.localBasePathUnicode) kv(L, '  Local path (Unicode)', printable(li.localBasePathUnicode));
      if (li.network) { kv(L, '  Network share', printable(li.network.netNameUnicode || li.network.netName)); if (li.network.deviceName) kv(L, '  Device name', li.network.deviceName); if (li.network.providerType) kv(L, '  Provider type', li.network.providerType); }
      if (li.commonPathSuffix) kv(L, '  Common path suffix', printable(li.commonPathSuffix));
    }
    section(L, 'String data');
    const labels = { name: 'Description', relativePath: 'Relative path', workingDir: 'Working directory', arguments: 'Arguments', iconLocation: 'Icon location' };
    if (!Object.keys(res.strings).length) L.push('  (none)');
    for (const [k, v] of Object.entries(res.strings)) {
      if (k === 'arguments' && pd && pd.count >= 8) kv(L, '  ' + labels[k], '[' + pd.count + ' leading whitespace characters] ' + printable(pd.trimmed) + '  [' + v.length + ' chars]');
      else kv(L, '  ' + labels[k], printable(v) + (k === 'arguments' ? '  [' + v.length + ' chars]' : ''));
    }
    section(L, 'Extra data blocks (' + res.extraBlocks.length + ')');
    for (const blk of res.extraBlocks) {
      L.push('  ' + blk.name + ' (' + blk.signature + ', ' + blk.size + ' bytes at ' + blk.offset + ')');
      for (const [k, v] of Object.entries(blk.fields)) {
        if (k === 'properties') { for (const pr of v) L.push('      ' + pr.name + ' [' + pr.type + '] = ' + printable(String(pr.value))); continue; }
        if (v && typeof v === 'object') {
          L.push('      ' + k + ': ' + v.guid + (v.version === 1 ? '  (UUID v1: MAC ' + v.mac + ', time ' + v.timestamp + ', clock seq ' + v.clockSequence + ')' : '  (UUID v' + v.version + ')'));
          continue;
        }
        L.push('      ' + k + ': ' + printable(String(v)));
      }
    }
    if (res.appended) {
      section(L, 'Appended data');
      kv(L, '  Offset', String(res.appended.offset));
      kv(L, '  Size', fmtSize(res.appended.size));
      kv(L, '  Type', res.appended.magic.label);
      const id = res.appended.identified || {};
      if (id.raw) kv(L, '  Identified', id.raw.type);
      if (id.base64) { kv(L, '  Base64 decodes to', id.base64.type + ', ' + id.base64.size + ' bytes'); kv(L, '  Decoded SHA-256', id.base64.sha256); }
      kv(L, '  MD5', res.appended.md5); kv(L, '  SHA-1', res.appended.sha1); kv(L, '  SHA-256', res.appended.sha256);
      L.push('  (enable the extract option to retrieve it as a data URL)');
    }
    pushWarnings(L, res.warnings);
    if (pd && pd.count >= 8) { section(L, 'Raw arguments (exact, including padding)'); L.push(printable(res.strings.arguments)); }
    return L.join('\n');
  });
}

export const OPS = guardOps([
  { id: 'lnk_parse', name: 'LNK Shortcut Parse', category: 'document_analysis', func: lnkParse, params: ['lnkExtractAppended'] },
]);
export const PARAMS = {
  lnkExtractAppended: { type: 'boolean', label: 'Extract appended data', description: 'Return the data appended after the shortcut structure as a data URL instead of the report', default: false },
};
