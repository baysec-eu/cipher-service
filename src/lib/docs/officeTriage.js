/**
 * Office document triage front door and report operations (category 'document_analysis').
 *
 * analyzeOfficeFile(bytes) -> {
 *   container: 'cfb' | 'ooxml' | 'rtf' | 'onenote' | 'xml' | 'zip' | 'unknown', format (human readable),
 *   size, hashes, cfb?, properties?, vba?, vbaTriage?, xlm?, objects?, ooxml?, rtf?, onenote?, msi?, msg?,
 *   docFields?, encryption?, findings: [{ severity, title, detail }], warnings[]
 * }
 *
 * Report ops take the catalogue's string input (hex / base64 / data URL) and return text.
 */

import { toBytes, bytesToBase64, bytesToHex } from '../binary/binUtils.js';
import { parseCFB, readStream, findEntry, isCFB, readOleProperties, formatDuration, printableName, childrenOf } from './cfb.js';
import { extractVba, pptEmbeddedStorages } from './ovba.js';
import { triageVba } from './vbaTriage.js';
import { parseBiffWorkbook, parseXlsxMacrosheets, parseXlsbWorkbook, DANGEROUS_XLM, isHighRiskXlm } from './xlm.js';
import { collectCfbObjects } from './oleObjects.js';
import { analyzeOoxml, analyzeOfficeXml, scanBinaryDocFields, scanTextDde } from './ooxml.js';
import { analyzeRtf, isRtf } from './rtf.js';
import { analyzeOneNote, detectOneNote } from './onenote.js';
import { parseMsi, isMsi, decodeCustomActionType, MSI_TRIAGE_TABLES } from './msi.js';
import { readZip, isZip, hashes, hexdump, sevRank, utf8, latin1, u16, u32, sniffMagic, printable } from './officeUtils.js';
import { guardOps } from './triageUtils.js';
import { trimEndNul } from '../util/trimEnd.js';

const SEP = '='.repeat(60);
const SUB = '-'.repeat(60);

// ---------------------------------------------------------------------------
// container detection
// ---------------------------------------------------------------------------
export function detectContainer(b) {
  if (!b || !b.length) return 'empty';
  if (isCFB(b)) return 'cfb';
  if (isZip(b)) return 'zip';
  if (isRtf(b)) return 'rtf';
  if (detectOneNote(b)) return 'onenote';
  const head = latin1(b, 0, Math.min(b.length, 2048)).replace(/^﻿|^\xEF\xBB\xBF/, '');
  if (/^\s*<\?xml/i.test(head) && /(w:wordDocument|pkg:package|urn:schemas-microsoft-com:office|schemas\.microsoft\.com\/office)/i.test(latin1(b, 0, Math.min(b.length, 65536)))) return 'xml';
  if (/^\s*\{\\rt/.test(head)) return 'rtf';
  return 'unknown';
}

function cfbFlavor(cfb) {
  const has = (n) => !!findEntry(cfb, n);
  if (has('EncryptionInfo') && has('EncryptedPackage')) return 'Encrypted OOXML document (agile / standard encryption container)';
  if (isMsi(cfb)) {
    const c = cfb.root.clsid;
    return c && c.startsWith('000C1086') ? 'Windows Installer patch (MSP)' : c && c.startsWith('000C1082') ? 'Windows Installer transform (MST)' : 'Windows Installer package (MSI)';
  }
  if (has('WordDocument')) return 'Word 97-2003 document (.doc / .dot)';
  if (has('Workbook')) return 'Excel 97-2003 workbook (.xls, BIFF8)';
  if (has('Book')) return 'Excel 5.0/95 workbook (.xls, BIFF5)';
  if (has('PowerPoint Document')) return 'PowerPoint 97-2003 presentation (.ppt / .pps)';
  if (cfb.root.clsid === '00020D0B-0000-0000-C000-000000000046' || cfb.streams.some((s) => s.name.startsWith('__substg1.0_'))) return 'Outlook message (.msg)';
  if (has('Quill')) return 'Publisher document (.pub)';
  if (has('VisioDocument')) return 'Visio drawing (.vsd)';
  if (has('\x01Ole10Native')) return 'OLE Package object (standalone)';
  if (findEntry(cfb, 'VBA/dir') || findEntry(cfb, 'VBA')) return 'VBA project storage (vbaProject.bin)';
  return 'Compound File (OLE2) container';
}

// ---------------------------------------------------------------------------
// Outlook .msg (minimal: header properties and attachments)
// ---------------------------------------------------------------------------
function analyzeMsg(cfb) {
  const prop = (base, id) => {
    const u = readStream(cfb, (base ? base + '/' : '') + `__substg1.0_${id}001F`);
    if (u) { let s = ''; for (let i = 0; i + 1 < u.length; i += 2) s += String.fromCharCode(u[i] | (u[i + 1] << 8)); return trimEndNul(s); }
    const a = readStream(cfb, (base ? base + '/' : '') + `__substg1.0_${id}001E`);
    return a ? trimEndNul(latin1(a)) : null;
  };
  const res = { subject: prop('', '0037'), from: prop('', '0C1A'), fromEmail: prop('', '0C1F') || prop('', '5D01'), to: prop('', '0E04'), cc: prop('', '0E03'), date: null, headers: prop('', '007D'), bodyLength: (prop('', '1000') || '').length, attachments: [] };
  for (const st of cfb.storages.filter((s) => /^__attach_version1\.0_#[0-9A-Fa-f]{8}$/.test(s.name) && s.parentId === 0)) {
    const base = st.path;
    const name = prop(base, '3707') || prop(base, '3704') || prop(base, '3001') || '(unnamed)';
    const data = readStream(cfb, base + '/__substg1.0_37010102');
    const embeddedMsg = findEntry(cfb, base + '/__substg1.0_3701000D');
    const a = { storage: base, name, mime: prop(base, '370E') };
    if (data) { a.size = data.length; a.hashes = hashes(data); a.magic = sniffMagic(data); a.data = data; }
    else if (embeddedMsg) a.embeddedMessage = true;
    res.attachments.push(a);
  }
  return res;
}

// ---------------------------------------------------------------------------
// front door
// ---------------------------------------------------------------------------
function vbaFromCfb(cfb, label, out) {
  const r = extractVba(cfb);
  for (const p of r.projects) { p.container = label; out.projects.push(p); }
  out.warnings.push(...r.warnings.map((w) => `${label}: ${w}`));
}

const STOMP_CAVEAT = 'Mismatch heuristics between compiled code and source have known false positives (modules edited in another Office version, string constants optimised away, add-ins saved by build tools); confirm by decompiling the compiled code.';

function addVbaFindings(res) {
  if (!res.vba || !res.vba.projects.length) return;
  const mods = res.vba.projects.flatMap((p) => p.modules);
  // module kind from the PROJECT stream (BaseClass = UserForm, Document = document module)
  const kindOf = (p, m) => {
    const e = p.project && p.project.modules ? p.project.modules.find((x) => String(x.name).toLowerCase() === String(m.name).toLowerCase()) : null;
    if (!e) return undefined;
    return /^BaseClass$/i.test(e.kind) ? 'form' : /^Document$/i.test(e.kind) ? 'document' : /^Class$/i.test(e.kind) ? 'class' : /^Module$/i.test(e.kind) ? 'standard' : undefined;
  };
  res.vbaTriage = triageVba(res.vba.projects.flatMap((p) => p.modules.map((m) => ({ name: m.name, source: m.source, kind: kindOf(p, m) }))));
  const t = res.vbaTriage;
  const sevFor = { high: 'high', medium: 'medium', low: 'low', none: 'info' };
  res.findings.push({ severity: sevFor[t.verdict.level] || 'medium', title: `VBA macros: ${mods.length} module(s) in ${res.vba.projects.length} project(s)`, detail: t.verdict.line + (t.verdict.reasons.length ? ' (' + t.verdict.reasons.join('; ') + ')' : '') });
  for (const p of res.vba.projects) {
    for (const m of p.modules) if (m.stomping) res.findings.push({ severity: 'medium', title: `Possible VBA stomping in module "${m.name}" (heuristic)`, detail: `${m.stomping.reason}; compiled code region ${m.pcodeSize} bytes in ${m.streamPath}. ${STOMP_CAVEAT}` });
    if (p.projectModuleMismatch && p.projectModuleMismatch.length) res.findings.push({ severity: 'medium', title: 'PROJECT stream lists modules missing from the dir stream', detail: p.projectModuleMismatch.join(', ') });
    if (p.unreferencedStreams && p.unreferencedStreams.length) res.findings.push({ severity: 'low', title: 'Streams in the VBA storage not referenced by the dir stream', detail: p.unreferencedStreams.map((s) => `${printableName(s.path)} (${s.size} bytes)`).join(', ') });
    const pr = p.project && p.project.protection;
    if (pr && (pr.passwordProtected || pr.userProtected || pr.visible === false)) res.findings.push({ severity: 'low', title: 'VBA project protected', detail: [pr.passwordProtected ? 'password protected' : null, pr.userProtected ? 'locked for viewing' : null, pr.visible === false ? 'not visible' : null].filter(Boolean).join(', ') });
  }
  if (t.autoExec.length) res.findings.push({ severity: t.verdict.level === 'high' ? 'medium' : 'low', title: `Auto-execution entry points (${t.autoExec.length})`, detail: t.autoExec.map((a) => `${a.keyword}${a.empty ? ' (empty body)' : ''} in ${a.modules.join(', ')}: ${a.description}`).join('; ') });
  for (const e of t.verdict.evidence || []) res.findings.push({ severity: t.verdict.level === 'high' ? 'high' : 'medium', title: `Macro capability: ${e.behaviour}`, detail: e.items.join('; ') });
  if (t.eventHandlers && t.eventHandlers.length) res.findings.push({ severity: 'info', title: `Event handlers (${t.eventHandlers.length}), not auto-execution`, detail: 'Run only when a form is shown, a control is used or a sheet changes: ' + t.eventHandlers.map((e) => e.keyword).join(', ') });
  if (t.iocs.urls.length) res.findings.push({ severity: 'medium', title: `URLs in macro code (${t.iocs.urls.length})`, detail: t.iocs.urls.join(' | ') });
  if (t.iocs.executables.length) res.findings.push({ severity: 'low', title: `Executable file names in macro code (${t.iocs.executables.length})`, detail: t.iocs.executables.join(', ') });
}

function addXlmFindings(res) {
  const x = res.xlm;
  if (!x) return;
  const macroSheets = x.sheets.filter((s) => s.typeCode === 1 || /macro sheet/i.test(s.type));
  for (const s of x.sheets) if (s.visibility === 'very hidden') res.findings.push({ severity: macroSheets.includes(s) ? 'high' : 'medium', title: `Very hidden sheet "${s.name}"`, detail: s.type });
  if (macroSheets.length) {
    const hidden = macroSheets.filter((s) => s.visibility !== 'visible');
    res.findings.push({ severity: hidden.length ? 'high' : 'medium', title: `Excel 4.0 macro sheet(s): ${macroSheets.length}`, detail: macroSheets.map((s) => `${s.name} (${s.visibility})`).join(', ') });
  }
  for (const n of x.definedNames) if (n.autoExec) res.findings.push({ severity: macroSheets.length ? 'high' : 'medium', title: `Auto-run defined name ${n.name}`, detail: `-> ${n.formula}` });
  const fns = new Set(x.formulas.flatMap((f) => f.functions));
  const risky = [...fns].filter(isHighRiskXlm);
  if (risky.length) res.findings.push({ severity: 'high', title: 'High-risk Excel 4.0 functions', detail: risky.join(', ') });
}

export function analyzeOfficeFile(bytes) {
  const res = { size: bytes ? bytes.length : 0, findings: [], warnings: [] };
  if (!bytes || !bytes.length) { res.container = 'empty'; res.format = 'empty input'; return res; }
  res.hashes = hashes(bytes);
  res.container = detectContainer(bytes);
  try {
    if (res.container === 'cfb') analyzeCfbInto(bytes, res);
    else if (res.container === 'zip') analyzeZipInto(bytes, res);
    else if (res.container === 'rtf') analyzeRtfInto(bytes, res);
    else if (res.container === 'onenote') {
      res.format = { one: 'OneNote section (.one)', onetoc2: 'OneNote table of contents (.onetoc2)', fsshttpb: 'OneNote cloud package (FSSHTTPB)' }[detectOneNote(bytes)];
      res.onenote = analyzeOneNote(bytes);
      res.findings.push(...res.onenote.findings);
      res.warnings.push(...res.onenote.warnings);
    } else if (res.container === 'xml') {
      res.officeXml = analyzeOfficeXml(utf8(bytes));
      res.format = res.officeXml.flavor;
      res.findings.push(...res.officeXml.findings);
    } else {
      const txt = sniffMagic(bytes).startsWith('Text') ? utf8(bytes) : '';
      const dde = txt ? scanTextDde(txt) : [];
      if (dde.length) {
        res.container = 'text';
        res.format = 'Text / CSV spreadsheet data';
        res.textDde = dde;
        for (const d of dde) res.findings.push({ severity: 'high', title: 'DDE formula in text / CSV data', detail: d.formula });
      } else {
        res.format = 'Unknown (not an OLE2, OOXML, RTF, OneNote or Office XML file)';
        res.warnings.push('Container not recognised: ' + sniffMagic(bytes));
      }
    }
  } catch (e) {
    res.warnings.push('Analysis aborted: ' + (e && e.message ? e.message : String(e)));
  }
  res.findings.sort((a, b) => sevRank(b.severity) - sevRank(a.severity));
  return res;
}

function analyzeCfbInto(bytes, res) {
  const cfb = parseCFB(bytes);
  res.cfb = cfb;
  res.warnings.push(...cfb.warnings);
  if (!cfb.ok) { res.format = 'Damaged Compound File'; res.findings.push({ severity: 'medium', title: 'Compound File could not be parsed', detail: cfb.error }); return; }
  res.format = cfbFlavor(cfb);
  if (cfb.orphans && cfb.orphans.length) res.findings.push({ severity: 'low', title: 'Orphaned directory entries (unreachable streams)', detail: cfb.orphans.map((e) => printableName(e.name)).join(', ') });
  // encryption container
  if (/Encrypted OOXML/.test(res.format)) {
    const info = readStream(cfb, 'EncryptionInfo');
    const v = info ? `${u16(info, 0)}.${u16(info, 2)}` : '?';
    const kind = v === '4.4' ? 'Agile encryption (XML descriptor)' : (v === '3.2' || v === '4.2' || v === '2.2') ? 'Standard encryption (AES / RC4 CryptoAPI)' : v === '3.3' || v === '4.3' ? 'Extensible encryption' : `version ${v}`;
    res.encryption = { kind, version: v };
    if (v === '4.4' && info) { const xml = utf8(info.subarray(8)); const m = /cipherAlgorithm="([^"]+)"[^>]*?hashAlgorithm="([^"]+)"/.exec(xml); if (m) res.encryption.detail = `${m[1]} / ${m[2]}`; }
    res.findings.push({ severity: 'medium', title: 'Password-encrypted OOXML document', detail: `${kind}${res.encryption.detail ? ' (' + res.encryption.detail + ')' : ''}. Content cannot be inspected without the password; encryption is commonly used to evade scanning.` });
  }
  res.properties = readOleProperties(cfb);
  res.warnings.push(...res.properties.warnings);
  // VBA
  res.vba = { projects: [], warnings: [] };
  vbaFromCfb(cfb, 'file', res.vba);
  // PowerPoint embedded storages
  if (findEntry(cfb, 'PowerPoint Document')) {
    const ps = pptEmbeddedStorages(cfb);
    res.warnings.push(...ps.warnings);
    res.pptStorages = [];
    for (const s of ps.storages) {
      const info = { offset: s.offset, note: s.note, size: s.bytes.length, hashes: hashes(s.bytes), magic: sniffMagic(s.bytes) };
      if (isCFB(s.bytes)) {
        const sub = parseCFB(s.bytes);
        info.cfbFlavor = sub.ok ? cfbFlavor(sub) : 'damaged';
        if (sub.ok) {
          vbaFromCfb(sub, `PowerPoint storage @${s.offset}`, res.vba);
          const objs = collectCfbObjects(sub).filter((o) => !o.isRoot || o.native);
          info.objects = objs;
        }
      }
      res.pptStorages.push(info);
    }
  }
  // Word: encryption flag and DDE / field heuristics
  const wd = readStream(cfb, 'WordDocument');
  if (wd && wd.length > 12) {
    const flags = u16(wd, 0x0A);
    if (flags & 0x0100) { res.encryption = { kind: (flags & 0x8000) ? 'XOR obfuscation' : 'RC4 encryption' }; res.findings.push({ severity: 'medium', title: 'Encrypted Word document', detail: res.encryption.kind }); }
    res.docFields = scanBinaryDocFields(wd);
    for (const f of res.docFields) if (f.severity !== 'info') res.findings.push({ severity: f.severity, title: `Word field ${f.kind} (string-level heuristic)`, detail: f.instruction });
  }
  // Excel BIFF
  const wb = readStream(cfb, 'Workbook') || readStream(cfb, 'Book');
  if (wb) {
    res.xlm = parseBiffWorkbook(wb);
    res.warnings.push(...res.xlm.warnings);
    if (res.xlm.encrypted) res.findings.push({ severity: 'medium', title: 'Encrypted Excel workbook (FILEPASS)', detail: res.xlm.encryption });
    addXlmFindings(res);
  }
  // embedded objects
  res.objects = collectCfbObjects(cfb).filter((o) => !o.isRoot || o.native || o.oleStream);
  addObjectFindings(res.objects, res.findings, '');
  if (res.pptStorages) for (const s of res.pptStorages) if (s.objects) addObjectFindings(s.objects, res.findings, `PowerPoint storage @${s.offset}: `);
  // MSI
  if (isMsi(cfb)) {
    res.msi = parseMsi(cfb);
    res.warnings.push(...res.msi.warnings);
    addMsiFindings(res);
  }
  // MSG
  if (/Outlook message/.test(res.format)) {
    res.msg = analyzeMsg(cfb);
    for (const a of res.msg.attachments) {
      const risky = /\.(exe|dll|scr|js|jse|vbs|vbe|hta|lnk|bat|cmd|ps1|iso|img|one|docm|xlsm)$/i.test(a.name) || (a.magic && /executable|shortcut/i.test(a.magic));
      res.findings.push({ severity: risky ? 'high' : 'low', title: `Attachment "${a.name}"`, detail: a.size != null ? `${a.size} bytes, ${a.magic}, SHA-256 ${a.hashes.sha256}` : (a.embeddedMessage ? 'embedded message' : 'no data stream') });
    }
  }
  addVbaFindings(res);
}

function addObjectFindings(objects, findings, prefix) {
  for (const o of objects) {
    if (o.native && o.native.payload) {
      const exe = /executable|shortcut|script/i.test(o.native.magic || '') || /\.(exe|dll|scr|js|jse|vbs|vbe|hta|lnk|bat|cmd|ps1|wsf|cpl|jar)$/i.test(o.native.fileName || '');
      const n = o.native;
      findings.push({ severity: exe ? 'critical' : 'high', title: `${prefix}Embedded OLE Package "${n.fileNameUnicode || n.fileName || '(no name)'}"`, detail: `${n.payload.length} bytes, ${n.magic}, source "${n.sourcePathUnicode || n.sourcePath}", temp "${n.tempPathUnicode || n.tempPath}", SHA-256 ${o.native.hashes.sha256} (storage ${printableName(o.storage)})` });
    }
    if (o.oleStream && o.oleStream.monikers && o.oleStream.monikers.length) {
      const urls = o.oleStream.monikers.filter((m) => m.url || m.path);
      if (urls.length) findings.push({ severity: 'high', title: `${prefix}Linked OLE object with moniker`, detail: urls.map((m) => `${m.type}: ${m.url || m.path}`).join(', ') + ` (storage ${printableName(o.storage)})` });
    }
    if (o.equation) findings.push({ severity: 'high', title: `${prefix}Equation Editor object`, detail: `storage ${printableName(o.storage)}; Equation Editor objects are a known exploit vehicle (indicator only)` });
    if (!o.isRoot && o.clsidName && /CVE|exploit|Package|Moniker|HTML Application|Script/i.test(o.clsidName) && !o.native) findings.push({ severity: 'medium', title: `${prefix}Embedded object class ${o.clsid}`, detail: `${o.clsidName} (storage ${printableName(o.storage)})` });
  }
}

function addMsiFindings(res) {
  const m = res.msi;
  const ca = m.tables.CustomAction;
  if (ca) {
    const ci = (n) => ca.columns.findIndex((c) => c.name === n);
    for (const r of ca.rows) {
      const d = decodeCustomActionType(r[ci('Type')] || 0);
      const sev = d.category === 'script' ? 'high' : d.category === 'executable' ? (d.deferredSystem ? 'high' : 'medium') : d.category === 'dll' ? 'medium' : 'info';
      if (sev === 'info') continue;
      res.findings.push({ severity: sev, title: `MSI custom action ${r[ci('Action')]} (${d.category})`, detail: `type ${d.type}: ${d.description}${d.flags.length ? '; ' + d.flags.join(', ') : ''}; source ${r[ci('Source')] ?? ''}; target ${printable(r[ci('Target')] ?? '')}` });
    }
  }
  for (const s of m.streams) {
    if (s.role === 'Binary table entry' && /executable|script/i.test(s.magic)) res.findings.push({ severity: 'medium', title: `MSI Binary stream ${s.name}`, detail: `${s.size} bytes, ${s.magic}, SHA-256 ${s.hashes.sha256}` });
  }
}

function analyzeZipInto(bytes, res) {
  if (bytes.length > 8 && (bytes[6] & 1)) {
    res.format = 'ZIP archive with encrypted entries';
    res.findings.push({ severity: 'low', title: 'Password-protected ZIP archive', detail: 'Entries are encrypted; content cannot be inspected without the password.' });
    return;
  }
  const z = readZip(bytes);
  if (!z.entries) { res.format = 'Damaged ZIP container'; res.findings.push({ severity: 'medium', title: 'ZIP container could not be read', detail: z.error }); return; }
  const entries = z.entries;
  if (!entries['[Content_Types].xml']) {
    res.container = 'zip';
    const mt = entries.mimetype ? latin1(entries.mimetype).trim() : '';
    res.format = mt.startsWith('application/vnd.oasis.opendocument') ? `OpenDocument package (${mt.split('.').pop()})` : 'ZIP archive (not an OOXML package)';
    res.zipEntries = Object.keys(entries).map((n) => ({ name: n, size: entries[n].length, magic: sniffMagic(entries[n]) }));
    // embedded OLE objects stored as Compound Files inside the archive (OpenDocument "Object N" parts and similar)
    res.objects = [];
    res.vba = { projects: [], warnings: [] };
    for (const n of Object.keys(entries)) {
      if (!isCFB(entries[n])) continue;
      const c = parseCFB(entries[n]);
      if (!c.ok) continue;
      for (const o of collectCfbObjects(c)) { o.part = n; res.objects.push(o); }
      vbaFromCfb(c, n, res.vba);
    }
    addObjectFindings(res.objects, res.findings, '');
    addVbaFindings(res);
    return;
  }
  res.container = 'ooxml';
  res.ooxml = analyzeOoxml(entries);
  res.format = `${res.ooxml.kind} Open XML package` + (res.ooxml.mainContentType ? ` (${res.ooxml.mainContentType.split('/').pop()})` : '');
  res.findings.push(...res.ooxml.findings);
  res.warnings.push(...res.ooxml.warnings);
  // properties
  res.properties = { core: res.ooxml.coreProps || null, app: res.ooxml.appProps || null, custom: res.ooxml.customProps || null };
  // VBA
  res.vba = { projects: [], warnings: [] };
  for (const part of res.ooxml.vbaParts) {
    const d = entries[part];
    if (!isCFB(d)) { res.warnings.push(`${part} is not a Compound File.`); continue; }
    const c = parseCFB(d);
    if (!c.ok) { res.warnings.push(`${part}: ${c.error}`); continue; }
    res.warnings.push(...c.warnings.map((w) => `${part}: ${w}`));
    vbaFromCfb(c, part, res.vba);
  }
  // XLM / sheets
  if (entries['xl/workbook.bin']) res.xlm = parseXlsbWorkbook(entries);
  else if (entries['xl/workbook.xml']) res.xlm = parseXlsxMacrosheets(entries);
  if (res.xlm) { res.warnings.push(...res.xlm.warnings); addXlmFindings(res); }
  // embedded OLE
  res.objects = [];
  for (const e of res.ooxml.embeddings) {
    const d = entries[e.part];
    if (isCFB(d)) {
      const c = parseCFB(d);
      if (c.ok) {
        const objs = collectCfbObjects(c);
        for (const o of objs) { o.part = e.part; res.objects.push(o); }
        e.cfbFlavor = cfbFlavor(c);
        // nested VBA in embedded legacy documents
        vbaFromCfb(c, e.part, res.vba);
      }
    }
  }
  addObjectFindings(res.objects, res.findings, '');
  addVbaFindings(res);
}

function analyzeRtfInto(bytes, res) {
  res.format = 'Rich Text Format document';
  res.rtf = analyzeRtf(bytes);
  res.findings.push(...res.rtf.findings);
  res.warnings.push(...res.rtf.warnings);
  // nested CFB objects inside RTF: VBA / OLE package storages
  res.vba = { projects: [], warnings: [] };
  for (const o of res.rtf.objects) {
    if (o.oleData && isCFB(o.oleData)) {
      const c = parseCFB(o.oleData);
      if (c.ok) { o.nestedObjects = collectCfbObjects(c); vbaFromCfb(c, `RTF object #${o.index}`, res.vba); addObjectFindings(o.nestedObjects.filter((x) => !x.isRoot || x.native), res.findings, `RTF object #${o.index}: `); }
    }
  }
  addVbaFindings(res);
}

// ===========================================================================
// Report helpers
// ===========================================================================
function getBytes(input) {
  let b;
  try { b = toBytes(input); } catch (e) { return { error: 'Error: could not decode input bytes: ' + e.message }; }
  if (!b || !b.length) return { error: 'Error: no input bytes supplied.' };
  return { bytes: b };
}

function safe(fn) {
  return (...args) => {
    try { return fn(...args); } catch (e) { return 'Error: ' + (e && e.message ? e.message : String(e)); }
  };
}

function head(L, title, res) {
  L.push(title);
  L.push(SEP);
  if (res) {
    L.push(`Format:   ${res.format}`);
    L.push(`Size:     ${res.size} bytes`);
    if (res.hashes) { L.push(`MD5:      ${res.hashes.md5}`); L.push(`SHA-1:    ${res.hashes.sha1}`); L.push(`SHA-256:  ${res.hashes.sha256}`); }
  }
}
function section(L, t) { L.push(''); L.push(t); L.push(SUB); }
function warningsBlock(L, warnings) {
  if (!warnings || !warnings.length) return;
  section(L, `Warnings (${warnings.length})`);
  for (const w of [...new Set(warnings)]) L.push('  - ' + printable(w));
}
function findingsBlock(L, findings) {
  section(L, `Findings (${findings.length})`);
  if (!findings.length) { L.push('  (none)'); return; }
  for (const f of findings.slice().sort((a, b) => sevRank(b.severity) - sevRank(a.severity))) L.push(`  [${f.severity.toUpperCase()}] ${printable(f.title)}${f.detail ? ' - ' + printable(f.detail) : ''}`);
}
function payloadOut(bytes, fmt) {
  const f = String(fmt || 'hexdump').toLowerCase();
  if (f === 'hex') return bytesToHex(bytes);
  if (f === 'base64') return bytesToBase64(bytes);
  if (f === 'dataurl') return 'data:application/octet-stream;base64,' + bytesToBase64(bytes);
  if (f === 'text') return latin1(bytes);
  return hexdump(bytes);
}
function needCfb(res, opName) {
  if (res.container !== 'cfb') return `Error: ${opName} needs an OLE2 / Compound File input (detected: ${res.format || res.container}).`;
  return null;
}

/** All CFBs reachable from the input: the file itself, vbaProject.bin and embeddings in OOXML, objects in RTF. */
function cfbsOf(bytes, res) {
  const out = [];
  if (res.container === 'cfb' && res.cfb && res.cfb.ok) out.push({ label: '(file)', cfb: res.cfb });
  if (res.container === 'ooxml') {
    const z = readZip(bytes).entries || {};
    for (const n of Object.keys(z)) if (isCFB(z[n])) out.push({ label: n, cfb: parseCFB(z[n]) });
  }
  if (res.container === 'rtf' && res.rtf) for (const o of res.rtf.objects) if (o.oleData && isCFB(o.oleData)) out.push({ label: `RTF object #${o.index}`, cfb: parseCFB(o.oleData) });
  return out;
}

// ===========================================================================
// ole_streams
// ===========================================================================
export const oleStreams = safe((input, oleStreamPath, docOutputFormat) => {
  const g = getBytes(input); if (g.error) return g.error;
  const res = analyzeOfficeFile(g.bytes);
  const list = cfbsOf(g.bytes, res);
  if (!list.length) return `Error: no Compound File (OLE2) structure found in the input (detected: ${res.format}).`;
  const want = String(oleStreamPath == null ? '' : oleStreamPath).trim();
  if (want) {
    for (const { label, cfb } of list) {
      const e = findEntry(cfb, want.replace(/\\x([0-9a-fA-F]{2})/g, (m, h) => String.fromCharCode(parseInt(h, 16))));
      if (e && e.typeCode === 2) {
        const d = readStream(cfb, e) || new Uint8Array(0);
        const f = String(docOutputFormat || 'hexdump').toLowerCase();
        if (f !== 'hexdump') return payloadOut(d, f);
        const L = [];
        head(L, `OLE Stream ${printableName(e.path)}`);
        L.push(`Container: ${label}`);
        L.push(`Size:      ${d.length} bytes`);
        const h = hashes(d);
        L.push(`MD5:       ${h.md5}`); L.push(`SHA-256:   ${h.sha256}`); L.push(`Type:      ${sniffMagic(d)}`);
        section(L, 'Content');
        L.push(hexdump(d));
        return L.join('\n');
      }
    }
    return `Error: stream "${want}" not found. Use ole_streams without a path to list every stream.`;
  }
  const L = [];
  head(L, 'OLE2 Streams and Storages', res);
  for (const { label, cfb } of list) {
    section(L, `Compound File: ${label}`);
    if (!cfb.ok) { L.push('  ' + cfb.error); continue; }
    const h = cfb.header;
    L.push(`  Version ${h.majorVersion}.${h.minorVersion}, sector ${h.sectorSize} bytes, mini sector ${h.miniSectorSize}, FAT sectors ${h.numFatSectors}, DIFAT sectors ${h.numDifatSectors}, mini FAT sectors ${h.numMiniFatSectors}, directory entries ${cfb.allEntries.length}`);
    L.push(`  Root CLSID: ${cfb.root.clsid || '(none)'}${cfb.root.clsidName ? ' - ' + cfb.root.clsidName : ''}`);
    if (cfb.root.modified) L.push(`  Root modified: ${cfb.root.modified}`);
    L.push('');
    L.push('  type     size       path');
    const sorted = cfb.entries.filter((e) => e.id !== 0).slice().sort((a, b) => (a.path < b.path ? -1 : a.path > b.path ? 1 : 0));
    for (const e of sorted) {
      L.push(`  ${(e.type === 'storage' ? 'storage' : 'stream').padEnd(8)} ${String(e.type === 'storage' ? '-' : e.size).padStart(9)}  ${printableName(e.path)}`);
      const extra = [];
      if (e.clsid) extra.push(`CLSID ${e.clsid}${e.clsidName ? ' (' + e.clsidName + ')' : ''}`);
      if (e.created) extra.push(`created ${e.created}`);
      if (e.modified) extra.push(`modified ${e.modified}`);
      if (extra.length) L.push(`                      ${extra.join('; ')}`);
    }
    if (cfb.orphans && cfb.orphans.length) {
      L.push('');
      L.push('  Orphaned entries (not reachable from the root):');
      for (const e of cfb.orphans) L.push(`    ${e.type} ${printableName(e.name)} ${e.size} bytes`);
    }
    if (cfb.warnings.length) { L.push(''); L.push('  Warnings:'); for (const w of cfb.warnings) L.push('    - ' + printable(w)); }
  }
  L.push('');
  L.push('Set the stream path parameter (for example "Macros/VBA/dir" or "\\x05SummaryInformation") to dump one stream.');
  return L.join('\n');
});

// ===========================================================================
// ole_properties
// ===========================================================================
const PROP_LABELS = {
  codepage: 'Code page', title: 'Title', subject: 'Subject', author: 'Author', keywords: 'Keywords', comments: 'Comments', template: 'Template',
  lastSavedBy: 'Last saved by', revisionNumber: 'Revision', totalEditTime: 'Total edit time', lastPrinted: 'Last printed', created: 'Created',
  lastSaved: 'Last saved', numPages: 'Pages', numWords: 'Words', numChars: 'Characters', creatingApplication: 'Application', security: 'Security',
  company: 'Company', manager: 'Manager', category: 'Category', lines: 'Lines', paragraphs: 'Paragraphs', slides: 'Slides', notes: 'Notes', hiddenSlides: 'Hidden slides',
  titlesOfParts: 'Titles of parts', headingPairs: 'Heading pairs', bytes: 'Bytes', characters: 'Characters (with spaces)', version: 'App version', linksUpToDate: 'Links up to date', sharedDoc: 'Shared document', hyperlinksChanged: 'Hyperlinks changed',
};
function fmtProp(k, v) {
  if (k === 'totalEditTime') return formatDuration(v);
  if (Array.isArray(v)) return v.map((x) => (x == null ? '' : String(x))).join(' | ');
  return v == null ? '' : String(v);
}
function propBlock(L, obj) {
  if (!obj) { L.push('  (not present)'); return; }
  const ks = Object.keys(obj);
  if (!ks.length) { L.push('  (empty)'); return; }
  for (const k of ks) { if (k === 'thumbnail') continue; L.push(`  ${(PROP_LABELS[k] || k).padEnd(24)} ${printable(fmtProp(k, obj[k]))}`); }
}

export const oleProperties = safe((input) => {
  const g = getBytes(input); if (g.error) return g.error;
  const res = analyzeOfficeFile(g.bytes);
  const L = [];
  head(L, 'Document Properties', res);
  if (res.container === 'cfb') {
    section(L, 'SummaryInformation'); propBlock(L, res.properties.summary);
    section(L, 'DocumentSummaryInformation'); propBlock(L, res.properties.docSummary);
    if (res.properties.userDefined) { section(L, 'User-defined properties'); propBlock(L, res.properties.userDefined); }
  } else if (res.container === 'ooxml') {
    section(L, 'Core properties (docProps/core.xml)'); propBlock(L, res.properties.core);
    section(L, 'Extended properties (docProps/app.xml)'); propBlock(L, res.properties.app);
    if (res.properties.custom) { section(L, 'Custom properties (docProps/custom.xml)'); propBlock(L, res.properties.custom); }
  } else return `Error: properties are available for OLE2 and OOXML documents only (detected: ${res.format}).`;
  warningsBlock(L, res.properties.warnings);
  return L.join('\n');
});

// ===========================================================================
// vba_extract
// ===========================================================================
export const vbaExtract = safe((input) => {
  const g = getBytes(input); if (g.error) return g.error;
  const res = analyzeOfficeFile(g.bytes);
  const L = [];
  head(L, 'VBA Macro Source', res);
  const projects = res.vba ? res.vba.projects : [];
  if (!projects.length) { L.push(''); L.push('No VBA project found.'); warningsBlock(L, res.vba ? res.vba.warnings : []); return L.join('\n'); }
  for (const p of projects) {
    section(L, `VBA project in ${p.container}${p.root ? ' / ' + p.root : ''}`);
    const pj = p.dir.project;
    L.push(`  Name:          ${pj.name || ''}`);
    L.push(`  System:        ${pj.syskind || ''}`);
    L.push(`  Code page:     ${pj.codepage}`);
    if (pj.version) L.push(`  Version:       ${pj.version}`);
    if (pj.docString) L.push(`  Description:   ${pj.docString}`);
    if (pj.constants) L.push(`  Constants:     ${pj.constants}`);
    if (p.dir.references.length) L.push(`  References:    ${p.dir.references.map((r) => r.name || r.libid).join(', ')}`);
    if (p.project) {
      const pr = p.project.protection;
      L.push(`  Protection:    password ${pr.passwordProtected == null ? 'unknown' : pr.passwordProtected ? 'YES' : 'no'}; locked for viewing ${pr.userProtected == null ? 'unknown' : pr.userProtected ? 'YES' : 'no'}; visible ${pr.visible == null ? 'unknown' : pr.visible ? 'yes' : 'NO'}`);
      if (p.project.properties.ID) L.push(`  Project ID:    ${p.project.properties.ID}`);
      if (p.project.hostExtenders.length) L.push(`  Host extender: ${p.project.hostExtenders.map((h) => h.value).join(' | ')}`);
    }
    L.push(`  Modules:       ${p.modules.length}`);
    for (const m of p.modules) {
      L.push('');
      L.push(`  ---- Module "${m.name}" (${m.type}) - stream ${printableName(m.streamPath)}, ${m.streamSize ?? 0} bytes, source offset ${m.textOffset ?? '?'}, compiled code region ${m.pcodeSize ?? 0} bytes`);
      if (m.stomping) L.push(`  !!!! Possible VBA stomping (heuristic): ${m.stomping.reason}`);
      for (const w of m.warnings) L.push(`  note: ${w}`);
      L.push(m.source || '(empty)');
    }
    if (p.projectText) { L.push(''); L.push('  ---- PROJECT stream'); L.push(p.projectText.replace(/\r\n/g, '\n').trimEnd()); }
    if (p.warnings.length) { L.push(''); for (const w of p.warnings) L.push('  note: ' + w); }
  }
  warningsBlock(L, res.vba.warnings);
  return L.join('\n');
});

// ===========================================================================
// vba_triage
// ===========================================================================
export const vbaTriageReport = safe((input) => {
  const g = getBytes(input); if (g.error) return g.error;
  const res = analyzeOfficeFile(g.bytes);
  const L = [];
  head(L, 'VBA Macro Triage', res);
  const projects = res.vba ? res.vba.projects : [];
  const mods = projects.flatMap((p) => p.modules);
  const xlmF = res.xlm ? res.xlm.formulas : [];
  // XLM formulas also participate in keyword triage (as one pseudo module)
  const t = res.vbaTriage || triageVba([]);
  L.push('');
  L.push(`Macros:     ${mods.length ? 'YES (' + mods.length + ' VBA module(s))' : 'no VBA'}${xlmF.length ? '; Excel 4.0 formulas: ' + xlmF.length : ''}`);
  L.push(`Auto-exec:  ${t.autoExec.length ? 'YES - ' + t.autoExec.map((a) => a.keyword).join(', ') : 'no'}${res.xlm && res.xlm.definedNames.some((n) => n.autoExec) ? ' (XLM: ' + res.xlm.definedNames.filter((n) => n.autoExec).map((n) => n.name).join(', ') + ')' : ''}`);
  const caps = Object.values(t.behaviours || {});
  L.push(`Capabilities: ${caps.length ? caps.map((b) => b.label).join(', ') : 'none found (no execution, download, file-drop, WMI or in-memory code usage)'}`);
  const kwGroups = Object.keys(t.suspicious).filter((g) => !/^Ambiguous/.test(g));
  L.push(`Keywords:   ${kwGroups.length ? kwGroups.join(', ') : 'none'}`);
  L.push(`Stomping:   ${mods.some((m) => m.stomping) ? 'POSSIBLE (heuristic, MEDIUM) in ' + mods.filter((m) => m.stomping).map((m) => m.name).join(', ') : 'no indication'}`);
  L.push(`Summary:    ${t.verdict.line} (level: ${t.verdict.level})`);
  if (t.verdict.reasons.length) L.push(`            ${t.verdict.reasons.join('; ')}`);
  section(L, 'Findings');
  const fl = res.findings.filter((f) => /VBA|Macro|Auto-execution|Event handlers|stomping|URLs in macro|Executable file names/i.test(f.title));
  if (!fl.length) L.push('  (none)');
  const ord = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
  for (const f of fl.slice().sort((a, b) => (ord[a.severity] ?? 9) - (ord[b.severity] ?? 9))) L.push(`  [${f.severity.toUpperCase()}] ${f.title}: ${f.detail}`);
  section(L, 'Capability evidence (API / object usage)');
  if (!caps.length) L.push('  (none)');
  for (const b of caps) { L.push(`  ${b.label}`); for (const e of b.evidence) L.push(`    ${e.module}: ${e.text}`); }
  if (mods.some((m) => m.stomping)) { section(L, 'VBA stomping (heuristic)'); for (const m of mods.filter((x) => x.stomping)) L.push(`  [MEDIUM] ${m.name}: ${m.stomping.reason}`); L.push('  ' + STOMP_CAVEAT); }
  section(L, 'Auto-execution triggers');
  if (!t.autoExec.length) L.push('  (none)');
  for (const a of t.autoExec) L.push(`  ${a.keyword.padEnd(24)} ${a.description}${a.empty ? ' (empty body, does nothing)' : ''}  [${a.modules.join(', ')}]`);
  section(L, 'Event handlers (not auto-execution: run when a form is shown, a control is used or a sheet changes)');
  if (!(t.eventHandlers || []).length) L.push('  (none)');
  for (const e of t.eventHandlers || []) L.push(`  ${e.keyword.padEnd(28)} ${e.kind}  [${e.modules.join(', ')}]`);
  if ((t.declares || []).length) {
    section(L, 'Declared external functions (Declare ... Lib)');
    for (const d of t.declares) L.push(`  ${d.name}${d.alias ? ' (alias ' + d.alias + ')' : ''}  Lib "${d.lib}"  [${d.module}]`);
  }
  section(L, 'Suspicious keywords by behaviour (reference keyword table)');
  if (!Object.keys(t.suspicious).length) L.push('  (none)');
  for (const [grp, list] of Object.entries(t.suspicious)) {
    L.push(`  ${grp}`);
    for (const e of list) L.push(`    ${e.keyword.padEnd(28)} x${String(e.count).padEnd(4)} ${e.description}  [${e.modules.join(', ')}]`);
  }
  const o = t.obfuscation;
  section(L, 'Obfuscation metrics');
  L.push(`  Chr/ChrW/ChrB calls: ${o.chrCalls} (${o.chrCallsUncommon ?? o.chrCalls} with arguments other than quotes, tabs and line breaks)   StrReverse: ${o.strReverse}   Xor: ${o.xor}   "..." & "..." joins: ${o.concatenations}   string literals >= 200 chars: ${o.longStrings}   line continuations: ${o.lineContinuations}`);
  section(L, 'Indicators of compromise');
  const io = t.iocs;
  const any = io.urls.length + io.ips.length + io.executables.length + io.files.length + io.emails.length;
  if (!any) L.push('  (none)');
  for (const u of io.urls) L.push(`  URL         ${u}`);
  for (const u of io.ips) L.push(`  IPv4        ${u}`);
  for (const u of io.executables) L.push(`  Executable  ${u}`);
  for (const u of io.files) L.push(`  File name   ${u}`);
  for (const u of io.emails) L.push(`  E-mail      ${u}`);
  section(L, 'Decoded strings (static, safe decodes only)');
  if (!t.decoded.length) L.push('  (none)');
  for (const d of t.decoded) L.push(`  [${d.kind}] (${d.module}) ${printable(d.encoded.length > 0 ? d.encoded : '')}\n      => ${printable(d.decoded)}`);
  if (xlmF.length) {
    section(L, 'Excel 4.0 macro evidence');
    const fns = [...new Set(xlmF.flatMap((f) => f.functions))];
    L.push(`  Functions: ${fns.join(', ')}`);
    const risky = fns.filter(isHighRiskXlm);
    if (risky.length) L.push(`  High-risk: ${risky.join(', ')}`);
    const xi = (() => { const all = xlmF.map((f) => f.formula + ' ' + f.strings.join(' ')).join('\n'); return all; })();
    const xio = triageVba([{ name: 'XLM', source: xi }]).iocs;
    for (const u of xio.urls) L.push(`  URL         ${u}`);
    for (const u of xio.executables) L.push(`  Executable  ${u}`);
  }
  warningsBlock(L, res.vba ? res.vba.warnings : []);
  return L.join('\n');
});

// ===========================================================================
// xlm_macros
// ===========================================================================
export const xlmMacros = safe((input) => {
  const g = getBytes(input); if (g.error) return g.error;
  const res = analyzeOfficeFile(g.bytes);
  const x = res.xlm;
  const L = [];
  head(L, 'Excel 4.0 (XLM) Macros', res);
  if (!x) { L.push(''); L.push('No Excel workbook structure found (needs .xls BIFF5/BIFF8, .xlsx/.xlsm/.xltm or .xlsb).'); return L.join('\n'); }
  if (x.biff) L.push(`Workbook: ${x.biff}${x.encrypted ? ' (ENCRYPTED: ' + x.encryption + ' - sheet streams cannot be decoded)' : ''}`);
  section(L, `Sheets (${x.sheets.length})`);
  for (const s of x.sheets) L.push(`  ${s.name.padEnd(28)} ${s.type.padEnd(24)} ${s.visibility}`);
  section(L, `Defined names (${x.definedNames.length})`);
  if (!x.definedNames.length) L.push('  (none)');
  for (const n of x.definedNames) L.push(`  ${n.name.padEnd(28)} ${printable(n.formula || '')}${n.autoExec ? '   <- runs automatically' : ''}${n.hidden ? '   (hidden)' : ''}`);
  section(L, `Formulas (${x.formulas.length})`);
  if (!x.formulas.length) L.push('  (none)');
  for (const f of x.formulas) L.push(`  ${f.sheet}!${f.cell.padEnd(8)} ${printable(f.formula)}${f.value !== undefined ? '   [value ' + printable(String(f.value)) + ']' : ''}`);
  if (x.cells && x.cells.length) {
    section(L, `Constant cells in macro sheets (${x.cells.length})`);
    for (const c of x.cells) L.push(`  ${c.sheet}!${c.cell.padEnd(8)} ${printable(String(c.value))}`);
  }
  const fns = [...new Set(x.formulas.flatMap((f) => f.functions))];
  section(L, 'Function evidence');
  L.push(`  All functions: ${fns.join(', ') || '(none)'}`);
  L.push(`  Notable:       ${fns.filter((f) => DANGEROUS_XLM.includes(f)).join(', ') || '(none)'}`);
  L.push(`  High-risk:     ${fns.filter(isHighRiskXlm).join(', ') || '(none)'}`);
  const strs = [...new Set(x.formulas.flatMap((f) => f.strings))];
  if (strs.length) { L.push('  String constants:'); for (const s of strs) L.push('    ' + JSON.stringify(s)); }
  warningsBlock(L, x.warnings);
  return L.join('\n');
});

// ===========================================================================
// ole_embedded_objects
// ===========================================================================
function allObjects(res) {
  const out = [];
  for (const o of res.objects || []) out.push({ where: o.part ? o.part + ' : ' + o.storage : o.storage, o });
  for (const s of res.pptStorages || []) for (const o of s.objects || []) out.push({ where: `PowerPoint ExOleObjStg @${s.offset} : ${o.storage}`, o });
  if (res.rtf) for (const r of res.rtf.objects) for (const o of r.nestedObjects || []) out.push({ where: `RTF object #${r.index} : ${o.storage}`, o });
  return out;
}

export const oleEmbeddedObjects = safe((input, docObjectIndex, docOutputFormat) => {
  const g = getBytes(input); if (g.error) return g.error;
  const res = analyzeOfficeFile(g.bytes);
  const objs = allObjects(res);
  const want = String(docObjectIndex == null ? '' : docObjectIndex).trim();
  if (want !== '') {
    const item = objs[+want];
    if (!item) return `Error: object #${want} not found (${objs.length} object(s)).`;
    const d = item.o.native && item.o.native.payload ? item.o.native.payload : item.o.packageStream ? item.o.packageStream.data : null;
    if (!d) return `Error: object #${want} carries no extractable payload (it is ${item.o.kind}).`;
    return payloadOut(d, docOutputFormat || 'hexdump');
  }
  const L = [];
  head(L, 'Embedded OLE Objects', res);
  if (res.ooxml && res.ooxml.embeddings.length) {
    section(L, `OOXML embedded parts (${res.ooxml.embeddings.length})`);
    for (const e of res.ooxml.embeddings) {
      L.push(`  ${e.part}  ${e.size} bytes  ${e.magic}${e.cfbFlavor ? ' - ' + e.cfbFlavor : ''}`);
      L.push(`      MD5 ${e.hashes.md5}  SHA-256 ${e.hashes.sha256}`);
    }
  }
  section(L, `OLE objects (${objs.length})`);
  if (!objs.length) L.push('  (none)');
  objs.forEach(({ where, o }, i) => {
    L.push(`  #${i}  ${printableName(where)}  - ${o.kind}`);
    if (o.clsid) L.push(`      CLSID      ${o.clsid}${o.clsidName ? ' (' + o.clsidName + ')' : ''}`);
    if (o.compObj) L.push(`      CompObj    user type "${o.compObj.userType || ''}", clipboard "${o.compObj.clipboardFormat || ''}", ProgID "${o.compObj.progId || ''}"`);
    if (o.oleStream) L.push(`      \\x01Ole    ${o.oleStream.linked ? 'LINKED object' : 'embedded object'}${o.oleStream.monikers && o.oleStream.monikers.length ? '; monikers: ' + o.oleStream.monikers.map((m) => m.type + (m.url ? ' ' + m.url : m.path ? ' ' + m.path : '')).join(', ') : ''}`);
    if (o.native) {
      const n = o.native;
      L.push(`      Package    file name "${printable(n.fileNameUnicode || n.fileName || '')}"`);
      L.push(`                 source path "${printable(n.sourcePathUnicode || n.sourcePath || '')}"`);
      L.push(`                 temp path "${printable(n.tempPathUnicode || n.tempPath || '')}"`);
      if (n.payload) {
        L.push(`                 payload ${n.payload.length} bytes, ${n.magic}`);
        L.push(`                 MD5 ${n.hashes.md5}`);
        L.push(`                 SHA-1 ${n.hashes.sha1}`);
        L.push(`                 SHA-256 ${n.hashes.sha256}`);
      }
      for (const w of n.warnings) L.push(`                 note: ${w}`);
    }
    if (o.packageStream) L.push(`      Package stream ${o.packageStream.size} bytes, ${o.packageStream.magic}, SHA-256 ${o.packageStream.hashes.sha256}`);
    if (o.equation) L.push(`      Equation Native stream ${o.equation.size} bytes${o.equation.hashes ? ', SHA-256 ' + o.equation.hashes.sha256 : ''}`);
    L.push(`      Streams    ${o.streams.join(', ')}`);
  });
  if (objs.some((x) => x.o.native || x.o.packageStream)) { L.push(''); L.push('Set the object index parameter to retrieve a payload (format: hexdump, hex, base64 or dataurl).'); }
  warningsBlock(L, res.warnings);
  return L.join('\n');
});

// ===========================================================================
// ooxml_triage
// ===========================================================================
export const ooxmlTriage = safe((input) => {
  const g = getBytes(input); if (g.error) return g.error;
  const res = analyzeOfficeFile(g.bytes);
  if (res.container === 'xml') {
    const L = []; head(L, 'Office XML Triage', res);
    findingsBlock(L, res.findings);
    section(L, `Field instructions (${res.officeXml.fields.length})`);
    for (const f of res.officeXml.fields) L.push(`  [${f.severity}] ${printable(f.instruction.trim())}`);
    if (res.officeXml.ddeLinks.length) { section(L, 'DDE formulas'); for (const d of res.officeXml.ddeLinks) L.push('  ' + d.formula); }
    return L.join('\n');
  }
  if (res.container !== 'ooxml') {
    if (res.cfb && res.encryption && /OOXML/.test(res.format)) return `Encrypted OOXML package\n${SEP}\n${res.encryption.kind}${res.encryption.detail ? ' (' + res.encryption.detail + ')' : ''}\nThe package (EncryptionInfo + EncryptedPackage streams) cannot be inspected without the password.`;
    return `Error: input is not an OOXML package (detected: ${res.format}).`;
  }
  const x = res.ooxml;
  const L = [];
  head(L, 'OOXML Package Triage', res);
  L.push(`Main part type: ${x.mainContentType || '(unknown)'}`);
  L.push(`Macro-enabled type: ${x.macroEnabledType ? 'yes' : 'no'}   VBA project: ${x.vbaParts.length ? x.vbaParts.join(', ') : 'none'}   ActiveX: ${x.activeX.length}   customUI: ${x.customUI.length}   embeddings: ${x.embeddings.length}`);
  findingsBlock(L, res.findings);
  section(L, `Parts (${x.parts.length})`);
  for (const p of x.parts) L.push(`  ${String(p.size).padStart(9)}  ${p.name}${p.contentType ? '  [' + p.contentType + ']' : ''}`);
  section(L, `External relationships (${x.external.length})`);
  if (!x.external.length) L.push('  (none)');
  for (const e of x.external) L.push(`  [${e.severity}] ${e.category}: ${e.target}\n      ${e.relsPart} ${e.id} type ${e.type}${e.note ? ' - ' + e.note : ''}`);
  section(L, `All relationships (${x.relationships.length})`);
  for (const r of x.relationships) L.push(`  ${r.source} ${r.id} ${r.type} -> ${r.target}${r.external ? ' (External)' : ''}`);
  if (x.fields.length) { section(L, `Word field instructions (${x.fields.length})`); for (const f of x.fields) L.push(`  [${f.severity}] ${printable(f.instruction.trim())}  (${f.part})`); }
  if (x.ddeLinks.length) { section(L, 'Spreadsheet DDE links'); for (const d of x.ddeLinks) L.push(`  ${d.command}${d.items.length ? ' items: ' + d.items.join(', ') : ''}  (${d.part})`); }
  if (x.externalLinks.length) { section(L, 'Spreadsheet external links'); for (const d of x.externalLinks) L.push(`  ${d.kind}${d.target ? ' ' + d.target : ''}${d.progId ? ' progId ' + d.progId : ''}  (${d.part})`); }
  if (x.activeX.length) { section(L, 'ActiveX controls'); for (const a of x.activeX) L.push(`  ${a.part}${a.classid ? '  {' + a.classid + '}' : ''}${a.persistence ? '  ' + a.persistence : ''}`); }
  if (x.customUI.length) { section(L, 'Ribbon customisation'); for (const c of x.customUI) L.push(`  ${c.part}: ${c.callbacks.map((cb) => cb.attribute + '=' + cb.macro).join(', ') || '(no callbacks)'}`); }
  section(L, 'Core properties'); propBlockSimple(L, x.coreProps);
  section(L, 'Extended properties'); propBlockSimple(L, x.appProps);
  if (x.customProps) { section(L, 'Custom properties'); propBlockSimple(L, x.customProps); }
  warningsBlock(L, res.warnings);
  return L.join('\n');
});
function propBlockSimple(L, o) { if (!o || !Object.keys(o).length) { L.push('  (none)'); return; } for (const [k, v] of Object.entries(o)) L.push(`  ${k.padEnd(18)} ${printable(String(v))}`); }

// ===========================================================================
// rtf_objects
// ===========================================================================
export const rtfObjects = safe((input, docObjectIndex, docOutputFormat) => {
  const g = getBytes(input); if (g.error) return g.error;
  if (detectContainer(g.bytes) !== 'rtf') return 'Error: input is not an RTF document (expected "{\\rt" at the start).';
  const res = analyzeOfficeFile(g.bytes);
  const r = res.rtf;
  const want = String(docObjectIndex == null ? '' : docObjectIndex).trim();
  if (want !== '') {
    const o = r.objects[+want];
    if (!o) return `Error: object #${want} not found (${r.objects.length} object(s)).`;
    const d = o.package && o.package.payload ? o.package.payload : o.oleData || o.raw;
    return payloadOut(d, docOutputFormat || 'hexdump');
  }
  const L = [];
  head(L, 'RTF Objects', res);
  L.push(`Header: ${JSON.stringify(r.header)}`);
  if (r.template) L.push(`Template: ${r.template}`);
  section(L, `Exploit-class indicators (${r.indicators.length}) - indicators, not verdicts`);
  if (!r.indicators.length) L.push('  (none)');
  for (const i of r.indicators) L.push(`  [${i.severity.toUpperCase()}] ${i.title} - ${printable(i.detail)}`);
  section(L, `Embedded objects (${r.objects.length})`);
  if (!r.objects.length) L.push('  (none)');
  for (const o of r.objects) {
    L.push(`  #${o.index}  objdata at offset ${o.start} (0x${o.start.toString(16)}), ${o.hexDigits} hex digits -> ${o.rawSize} bytes`);
    if (o.objClass) L.push(`      \\objclass   ${o.objClass}`);
    if (o.objFlags && o.objFlags.length) L.push(`      flags       ${o.objFlags.join(', ')}`);
    if (o.ole1) {
      for (const w of o.ole1.warnings || []) L.push(`      note        ${w}`);
      L.push(`      OLE 1.0     ${o.ole1.kind}, class "${o.ole1.className}"${o.ole1.topic ? ', topic "' + o.ole1.topic + '"' : ''}${o.ole1.item ? ', item "' + o.ole1.item + '"' : ''}, data ${o.oleData.length} bytes (${o.oleDataMagic})`);
      L.push(`      data MD5    ${o.oleDataHashes.md5}   SHA-256 ${o.oleDataHashes.sha256}`);
    } else L.push(`      not a well-formed OLE 1.0 object; raw ${o.magic}, MD5 ${o.hashes.md5}`);
    if (o.package) {
      L.push(`      Package     file "${printable(o.package.fileName)}", source "${printable(o.package.sourcePath)}", temp "${printable(o.package.tempPath)}"`);
      L.push(`                  payload ${o.package.payloadSize} bytes, ${o.package.magic}`);
      L.push(`                  MD5 ${o.package.hashes.md5}  SHA-256 ${o.package.hashes.sha256}`);
    }
    if (o.cfb) L.push(`      CFB         root CLSID ${o.cfb.clsid || '(none)'}${o.cfb.clsidName ? ' (' + o.cfb.clsidName + ')' : ''}; streams: ${o.cfb.streams.map(printableName).join(', ')}`);
    if (o.monikers.length) L.push(`      monikers    ${o.monikers.map((m) => m.type + (m.url ? ' ' + m.url : m.path ? ' ' + m.path : '')).join(', ')}`);
    const ob = o.obfuscation;
    if (ob.bin || ob.quoteSymbols || ob.controlWords || ob.groups || o.nonHexDropped) L.push(`      obfuscation \\bin ${ob.bin}, \\' ${ob.quoteSymbols}, control words ${ob.controlWords}, groups ${ob.groups}, junk chars ${o.nonHexDropped}`);
  }
  if (r.fields.length) { section(L, `Field instructions (${r.fields.length})`); for (const f of r.fields) L.push(`  [${f.severity}] ${printable(f.instruction)}`); }
  if (r.objects.length) { L.push(''); L.push('Set the object index parameter to retrieve an object payload (OLE Package content, else the OLE data).'); }
  warningsBlock(L, r.warnings);
  return L.join('\n');
});

// ===========================================================================
// onenote_embedded
// ===========================================================================
export const onenoteEmbedded = safe((input, docObjectIndex, docOutputFormat) => {
  const g = getBytes(input); if (g.error) return g.error;
  const fmt = detectOneNote(g.bytes);
  if (!fmt) return 'Error: input is not a OneNote file (file-format GUID not found at offset 0).';
  const r = analyzeOneNote(g.bytes);
  const want = String(docObjectIndex == null ? '' : docObjectIndex).trim();
  if (want !== '') {
    const e = r.embedded[+want];
    if (!e) return `Error: embedded file #${want} not found (${r.embedded.length} file(s)).`;
    return payloadOut(e.data, docOutputFormat || 'hexdump');
  }
  const res = { format: { one: 'OneNote section (.one)', onetoc2: 'OneNote table of contents (.onetoc2)', fsshttpb: 'OneNote cloud package (FSSHTTPB)' }[fmt], size: g.bytes.length, hashes: hashes(g.bytes) };
  const L = [];
  head(L, 'OneNote Embedded Files', res);
  findingsBlock(L, r.findings);
  section(L, `Embedded file data objects (${r.embedded.length})`);
  if (!r.embedded.length) L.push('  (none)');
  for (const e of r.embedded) {
    L.push(`  #${e.index}  offset ${e.dataOffset} (0x${e.dataOffset.toString(16)}), ${e.size} bytes${e.size !== e.declaredSize ? ' (declared ' + e.declaredSize + ')' : ''}, ${e.magic}${e.footerOk ? '' : ', FOOTER MISSING'}`);
    L.push(`      MD5 ${e.hashes.md5}  SHA-1 ${e.hashes.sha1}`);
    L.push(`      SHA-256 ${e.hashes.sha256}`);
  }
  if (r.strings.fileNames.length) { section(L, 'File names seen in the notebook'); for (const f of r.strings.fileNames) L.push('  ' + printable(f)); }
  if (r.strings.urls.length) { section(L, 'URLs / hyperlinks'); for (const u of r.strings.urls) L.push('  ' + printable(u)); }
  if (r.strings.text.length) { section(L, 'Text strings'); for (const t of r.strings.text) L.push('  ' + printable(t)); }
  if (r.embedded.length) { L.push(''); L.push('Set the object index parameter to retrieve an embedded file (format: hexdump, hex, base64 or dataurl).'); }
  warningsBlock(L, r.warnings);
  return L.join('\n');
});

// ===========================================================================
// msi_tables
// ===========================================================================
export const msiTables = safe((input, msiTable) => {
  const g = getBytes(input); if (g.error) return g.error;
  const res = analyzeOfficeFile(g.bytes);
  if (!res.msi) return `Error: input is not a Windows Installer database (detected: ${res.format}).`;
  const m = res.msi;
  const L = [];
  head(L, 'Windows Installer Database', res);
  findingsBlock(L, res.findings.filter((f) => /^MSI/.test(f.title)));
  const sum = res.properties && res.properties.summary;
  if (sum) { section(L, 'Summary information'); propBlock(L, sum); }
  L.push('');
  L.push(`String pool: ${m.stringPool.count} strings, code page ${m.stringPool.codepage}${m.stringPool.longRefs ? ', 3-byte string references' : ''}`);
  section(L, `Tables (${m.tableNames.length})`);
  for (const t of m.tableNames) L.push(`  ${t.padEnd(32)} ${m.tables[t] ? m.tables[t].rows.length + ' row(s)' : '(no data)'}`);
  const want = String(msiTable == null ? '' : msiTable).trim();
  const dump = want ? m.tableNames.filter((t) => t.toLowerCase() === want.toLowerCase()) : MSI_TRIAGE_TABLES.filter((t) => m.tables[t]);
  if (want && !dump.length) return `Error: table "${want}" not found. Tables: ${m.tableNames.join(', ')}`;
  for (const t of dump) {
    const tb = m.tables[t];
    if (!tb) continue;
    section(L, `${t} (${tb.rows.length} row(s))`);
    L.push('  ' + tb.columns.map((c) => c.name + (c.key ? '*' : '')).join(' | '));
    const ti = tb.columns.findIndex((c) => c.name === 'Type');
    for (const r of tb.rows) {
      L.push('  ' + r.map((v) => (v == null ? '' : printable(String(v)))).join(' | '));
      if (t === 'CustomAction' && ti >= 0) {
        const d = decodeCustomActionType(r[ti] || 0);
        L.push(`      -> type ${d.type}: ${d.description} [${d.category}]${d.flags.length ? '; ' + d.flags.join(', ') : ''}`);
      }
    }
  }
  section(L, 'Streams (cabinets, Binary table entries and others)');
  for (const s of m.streams.filter((x) => !x.isTable)) {
    L.push(`  ${printable(s.name).padEnd(40)} ${String(s.size).padStart(9)} bytes  ${s.role}  ${s.magic}`);
    L.push(`      MD5 ${s.hashes.md5}  SHA-256 ${s.hashes.sha256}`);
  }
  warningsBlock(L, m.warnings);
  return L.join('\n');
});

// ===========================================================================
// office_analyze (combined)
// ===========================================================================
export const officeAnalyze = safe((input) => {
  const g = getBytes(input); if (g.error) return g.error;
  const res = analyzeOfficeFile(g.bytes);
  const L = [];
  head(L, 'Office Document Analysis', res);
  const mods = res.vba ? res.vba.projects.flatMap((p) => p.modules) : [];
  L.push('');
  L.push(`VBA macros:        ${mods.length ? mods.length + ' module(s)' : 'none'}${res.vbaTriage ? ' - ' + res.vbaTriage.verdict.line : ''}`);
  if (res.xlm) L.push(`Excel 4.0 macros:  ${res.xlm.sheets.filter((s) => s.typeCode === 1).length} macro sheet(s), ${res.xlm.formulas.length} formula(s)`);
  if (res.objects) L.push(`Embedded objects:  ${allObjects(res).length}`);
  if (res.ooxml) L.push(`External links:    ${res.ooxml.external.length}`);
  if (res.rtf) L.push(`RTF objects:       ${res.rtf.objects.length}`);
  if (res.onenote) L.push(`OneNote files:     ${res.onenote.embedded.length}`);
  if (res.msi) L.push(`MSI tables:        ${res.msi.tableNames.length}`);
  if (res.encryption) L.push(`Encryption:        ${res.encryption.kind}`);
  findingsBlock(L, res.findings);
  // properties
  if (res.properties && (res.properties.summary || res.properties.docSummary)) {
    section(L, 'Properties');
    const p = { ...(res.properties.summary || {}), ...(res.properties.docSummary || {}) };
    for (const k of ['title', 'subject', 'author', 'lastSavedBy', 'template', 'creatingApplication', 'company', 'created', 'lastSaved', 'lastPrinted', 'revisionNumber', 'totalEditTime', 'numPages', 'numWords', 'codepage']) if (p[k] != null && p[k] !== '') L.push(`  ${(PROP_LABELS[k] || k).padEnd(24)} ${printable(fmtProp(k, p[k]))}`);
  } else if (res.properties && (res.properties.core || res.properties.app)) {
    section(L, 'Properties');
    propBlockSimple(L, { ...(res.properties.core || {}), ...(res.properties.app || {}) });
  }
  if (res.vbaTriage && mods.length) {
    const t = res.vbaTriage;
    section(L, 'Macro triage summary');
    L.push(`  Auto-exec: ${t.autoExec.map((a) => a.keyword).join(', ') || 'none'}`);
    for (const [grp, list] of Object.entries(t.suspicious)) L.push(`  ${grp}: ${list.map((e) => e.keyword).join(', ')}`);
    if (t.iocs.urls.length) L.push(`  URLs: ${t.iocs.urls.join(' | ')}`);
    if (t.iocs.ips.length) L.push(`  IPs: ${t.iocs.ips.join(', ')}`);
    if (t.iocs.executables.length) L.push(`  Executables: ${t.iocs.executables.join(', ')}`);
    for (const d of t.decoded) L.push(`  Decoded [${d.kind}]: ${printable(d.decoded)}`);
  }
  if (res.zipEntries) { section(L, 'ZIP entries'); for (const e of res.zipEntries) L.push(`  ${String(e.size).padStart(9)}  ${e.name}`); }
  L.push('');
  L.push('Detail reports: ole_streams, ole_properties, vba_extract, vba_triage, xlm_macros, ole_embedded_objects, ooxml_triage, rtf_objects, onenote_embedded, msi_tables.');
  warningsBlock(L, res.warnings);
  return L.join('\n');
});

// ===========================================================================
// catalogue
// ===========================================================================
export const PARAMS = {
  oleStreamPath: { type: 'string', label: 'Stream path', description: 'Stream to dump, e.g. "Macros/VBA/dir" or "\\x05SummaryInformation"; empty lists every storage and stream', default: '' },
  docObjectIndex: { type: 'string', label: 'Object index', description: 'Index of the embedded object / file to return as payload; empty lists all objects', default: '' },
  docOutputFormat: {
    type: 'select', label: 'Payload format', description: 'How a dumped stream or payload is returned',
    options: [
      { value: 'hexdump', label: 'Hex dump' },
      { value: 'hex', label: 'Hex' },
      { value: 'base64', label: 'Base64' },
      { value: 'dataurl', label: 'Data URL' },
      { value: 'text', label: 'Text (Latin-1)' },
    ],
    default: 'hexdump',
  },
  msiTable: { type: 'string', label: 'Table', description: 'MSI table to dump in full (e.g. CustomAction); empty dumps the triage tables', default: '' },
};

const CAT = 'document_analysis';
export const OPS = guardOps([
  { id: 'office_analyze', name: 'Office Document Analysis', category: CAT, func: officeAnalyze, params: [] },
  { id: 'ole_streams', name: 'OLE2 Streams', category: CAT, func: oleStreams, params: ['oleStreamPath', 'docOutputFormat'] },
  { id: 'ole_properties', name: 'Office Document Properties', category: CAT, func: oleProperties, params: [] },
  { id: 'vba_extract', name: 'VBA Macro Extract', category: CAT, func: vbaExtract, params: [] },
  { id: 'vba_triage', name: 'VBA Macro Triage', category: CAT, func: vbaTriageReport, params: [] },
  { id: 'xlm_macros', name: 'Excel 4.0 Macros', category: CAT, func: xlmMacros, params: [] },
  { id: 'ole_embedded_objects', name: 'Embedded OLE Objects', category: CAT, func: oleEmbeddedObjects, params: ['docObjectIndex', 'docOutputFormat'] },
  { id: 'ooxml_triage', name: 'OOXML Package Triage', category: CAT, func: ooxmlTriage, params: [] },
  { id: 'rtf_objects', name: 'RTF Objects', category: CAT, func: rtfObjects, params: ['docObjectIndex', 'docOutputFormat'] },
  { id: 'onenote_embedded', name: 'OneNote Embedded Files', category: CAT, func: onenoteEmbedded, params: ['docObjectIndex', 'docOutputFormat'] },
  { id: 'msi_tables', name: 'MSI Tables', category: CAT, func: msiTables, params: ['msiTable'] },
]);
