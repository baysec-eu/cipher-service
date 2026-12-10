/**
 * OOXML package triage (docx / docm / dotm / xlsx / xlsm / xlsb / pptx / pptm ...).
 *
 * analyzeOoxml(entries) where entries = { partName: Uint8Array } (from the ZIP reader) ->
 * { kind, parts[], contentTypes{defaults, overrides}, relationships[], external[], vbaParts[], activeX[],
 *   customUI[], embeddings[], fields[], ddeLinks[], externalLinks[], coreProps, appProps, findings[], warnings[] }
 *
 * classifyExternalRel(rel) -> { category, severity, note }
 * extractWordFields(xml)   -> [{ instruction, kind, part }]  (fldSimple + complex fields)
 * scanBinaryDocFields(bytes) -> heuristic field-code scan of a legacy Word stream (0x13 ... 0x14/0x15)
 */

import { biff12Records, xlWide } from './xlm.js';
import { utf8, xmlFindTags, xmlText, xmlUnescape, xmlAttrs, hashes, sniffMagic } from './officeUtils.js';

const REL_NS_TAIL = (t) => String(t || '').split('/').pop();

export function classifyExternalRel(rel) {
  const type = REL_NS_TAIL(rel.Type);
  const target = rel.Target || '';
  const isUNC = /^\\\\|^file:\/\/\/?\\\\|^file:\/\/[^/]/i.test(target);
  const isRemote = /^(https?|ftp|webdav|ms-\w+):/i.test(target) || isUNC || /^mhtml:/i.test(target);
  const t = type.toLowerCase();
  let category, severity, note = '';
  if (t === 'attachedtemplate') { category = 'Remote template injection'; severity = isRemote ? 'high' : 'medium'; note = 'The document loads its template from this location when opened; a remote template can carry macros or exploits.'; }
  else if (t === 'oleobject') { category = 'External OLE object link'; severity = 'high'; note = 'Linked OLE object fetched from outside the document (classic remote OLE / HTA delivery).'; }
  else if (t === 'frame') { category = 'External frame'; severity = isRemote ? 'high' : 'medium'; note = 'Frameset content loaded from an external location (webSettings frame injection).'; }
  else if (t === 'subdocument') { category = 'External subdocument'; severity = 'medium'; note = 'Master document pulls a subdocument from outside the file.'; }
  else if (t === 'hyperlink') { category = 'Hyperlink'; severity = isUNC ? 'medium' : 'info'; note = isUNC ? 'UNC hyperlink target: clicking can leak NTLM credentials.' : 'Clickable link.'; }
  else if (t === 'image') { category = 'Remote image'; severity = isUNC ? 'medium' : 'low'; note = isUNC ? 'Image loaded from a UNC path on open: can leak NTLM credentials.' : 'Image fetched on open (tracking / beacon).'; }
  else if (t === 'externallinkpath' || t === 'externallink' || t === 'xlexternallinkpath/xlpathmissing') { category = 'External workbook link'; severity = isRemote ? 'medium' : 'low'; note = 'Spreadsheet references data in another workbook.'; }
  else if (t === 'video' || t === 'audio' || t === 'media') { category = 'External media'; severity = 'low'; }
  else { category = `External reference (${type})`; severity = isRemote ? 'medium' : 'low'; }
  if (isUNC && severity !== 'high') note += ' UNC path.';
  return { category, severity, note: note.trim(), remote: isRemote, unc: isUNC };
}

function relsSource(relsPath) {
  // xl/_rels/workbook.xml.rels -> xl/workbook.xml ; _rels/.rels -> (package)
  const m = /^(.*?)_rels\/(.*)\.rels$/.exec(relsPath);
  if (!m) return relsPath;
  return (m[1] + m[2]) || '(package)';
}

// ---------------------------------------------------------------------------
// Word fields
// ---------------------------------------------------------------------------
const DANGEROUS_FIELDS = {
  DDE: 'high', DDEAUTO: 'high', INCLUDETEXT: 'medium', INCLUDEPICTURE: 'low', IMPORT: 'medium', LINK: 'medium',
  INCLUDE: 'medium', MACROBUTTON: 'medium', AUTOTEXT: 'info', QUOTE: 'info', HYPERLINK: 'info', SET: 'info', ASK: 'info', FILLIN: 'info',
};

function fieldKind(instr) {
  const m = /^\s*([A-Za-z]+)/.exec(instr);
  return m ? m[1].toUpperCase() : '';
}

export function fieldSeverity(instr) {
  const k = fieldKind(instr);
  let sev = DANGEROUS_FIELDS[k] || 'info';
  if ((k === 'INCLUDEPICTURE' || k === 'INCLUDETEXT' || k === 'LINK' || k === 'IMPORT') && /(https?:|\\\\|ftp:)/i.test(instr)) sev = sev === 'low' ? 'medium' : 'high';
  if (k === 'QUOTE' && (instr.match(/\d{2,3}/g) || []).length > 10) sev = 'medium'; // QUOTE with char-code lists is a DDE obfuscation trick
  return sev;
}

export function extractWordFields(xml, part = '') {
  const out = [];
  // simple fields
  for (const t of xmlFindTags(xml, 'fldSimple')) {
    const instr = t.attrs['w:instr'] || t.attrs.instr || '';
    out.push({ part, instruction: instr, kind: fieldKind(instr), simple: true });
  }
  // complex fields: walk fldChar / instrText in document order
  const re = /<(?:\w+:)?fldChar\b[^>]*?fldCharType\s*=\s*"(begin|separate|end)"[^>]*>|<(?:\w+:)?instrText\b[^>]*?(?:\/>|>([\s\S]*?)<\/(?:\w+:)?instrText>)/g;
  const stack = [];
  let m;
  while ((m = re.exec(xml))) {
    if (m[1] === 'begin') stack.push({ text: '', inInstr: true });
    else if (m[1] === 'separate') { if (stack.length) stack[stack.length - 1].inInstr = false; }
    else if (m[1] === 'end') {
      const f = stack.pop();
      if (f && f.text.trim()) out.push({ part, instruction: f.text, kind: fieldKind(f.text), simple: false });
    } else if (m[2] != null || m[0].includes('instrText')) {
      const txt = xmlUnescape(m[2] || '');
      if (stack.length && stack[stack.length - 1].inInstr) stack[stack.length - 1].text += txt;
      else if (!stack.length && txt.trim()) out.push({ part, instruction: txt, kind: fieldKind(txt), simple: false, orphan: true });
    }
  }
  for (const f of stack) if (f.text.trim()) out.push({ part, instruction: f.text, kind: fieldKind(f.text), simple: false, unterminated: true });
  for (const f of out) f.severity = fieldSeverity(f.instruction);
  return out;
}

/**
 * Heuristic field-code scan of a legacy binary Word stream: field instructions sit
 * between 0x13 (begin) and 0x14 (separator) or 0x15 (end) in the text, either as
 * 8-bit characters or UTF-16LE code units. String-level only.
 */
export function scanBinaryDocFields(b) {
  const out = [];
  const seen = new Set();
  const push = (s, enc, off) => {
    const t = s.replace(/[\x00-\x08\x0b\x0c\x0e-\x1f]/g, '').trim();
    if (t.length < 2 || !/^[A-Za-z]/.test(t)) return;
    const kind = fieldKind(t);
    if (!kind || kind.length < 2) return;
    const key = enc + ':' + off;
    if (seen.has(key)) return;
    seen.add(key);
    out.push({ instruction: t, kind, encoding: enc, offset: off, severity: fieldSeverity(t) });
  };
  // 8-bit
  for (let i = 0; i < b.length; i++) {
    if (b[i] !== 0x13) continue;
    let j = i + 1, s = '';
    while (j < b.length && j - i < 2048 && b[j] !== 0x14 && b[j] !== 0x15 && b[j] !== 0x13 && b[j] !== 0) { s += String.fromCharCode(b[j]); j++; }
    if (j < b.length && (b[j] === 0x14 || b[j] === 0x15 || b[j] === 0x13)) push(s, 'cp1252', i);
  }
  // UTF-16LE
  for (let i = 0; i + 1 < b.length; i++) {
    if (b[i] !== 0x13 || b[i + 1] !== 0x00) continue;
    let j = i + 2, s = '';
    while (j + 1 < b.length && j - i < 4096) {
      const c = b[j] | (b[j + 1] << 8);
      if (c === 0x14 || c === 0x15 || c === 0x13 || c === 0) break;
      s += String.fromCharCode(c); j += 2;
    }
    if (j + 1 < b.length) { const c = b[j] | (b[j + 1] << 8); if (c === 0x14 || c === 0x15 || c === 0x13) push(s, 'utf-16le', i); }
  }
  return out.filter((f) => /^(DDE|DDEAUTO|INCLUDE|INCLUDETEXT|INCLUDEPICTURE|IMPORT|LINK|HYPERLINK|MACROBUTTON|QUOTE|AUTOTEXT|SET|ASK|FILLIN|PAGE|NUMPAGES|DATE|TIME|TOC|REF|MERGEFIELD|EMBED|SEQ|IF|FORMTEXT|FORMCHECKBOX|FORMDROPDOWN|SYMBOL|EQ|PAGEREF|NOTEREF|SHAPE|PRINT|GOTOBUTTON|DOCPROPERTY|FILENAME|USERNAME|CREATEDATE|SAVEDATE|AUTHOR|TITLE|COMMENTS|ADVANCE|LISTNUM|STYLEREF|INDEX|TA|TC|XE|RD|BARCODE|DISPLAYBARCODE|MERGEBARCODE|ADDRESSBLOCK|GREETINGLINE|DATABASE|BIDIOUTLINE|COMPARE|NEXT|NEXTIF|SKIPIF|MERGEREC|MERGESEQ|SECTION|SECTIONPAGES|FILESIZE|KEYWORDS|LASTSAVEDBY|NUMCHARS|NUMWORDS|PRIVATE|REVNUM|SUBJECT|TEMPLATE|USERADDRESS|USERINITIALS|INFO|EDITTIME|PRINTDATE|CITATION|BIBLIOGRAPHY|AUTONUM|AUTONUMLGL|AUTONUMOUT)$/i.test(f.kind));
}

// ---------------------------------------------------------------------------
// Properties
// ---------------------------------------------------------------------------
function parseCore(xml) {
  const g = (n) => xmlText(xml, n);
  return {
    title: g('title'), subject: g('subject'), creator: g('creator'), keywords: g('keywords'), description: g('description'),
    lastModifiedBy: g('lastModifiedBy'), revision: g('revision'), created: g('created'), modified: g('modified'),
    lastPrinted: g('lastPrinted'), category: g('category'), contentStatus: g('contentStatus'), language: g('language'), version: g('version'),
  };
}
function parseApp(xml) {
  const g = (n) => xmlText(xml, n);
  return {
    application: g('Application'), appVersion: g('AppVersion'), template: g('Template'), company: g('Company'), manager: g('Manager'),
    totalTime: g('TotalTime'), pages: g('Pages'), words: g('Words'), characters: g('Characters'), lines: g('Lines'), paragraphs: g('Paragraphs'),
    slides: g('Slides'), docSecurity: g('DocSecurity'), hyperlinkBase: g('HyperlinkBase'),
  };
}
const strip = (o) => Object.fromEntries(Object.entries(o).filter(([, v]) => v != null && v !== ''));

// ---------------------------------------------------------------------------
// Main
// ---------------------------------------------------------------------------
export function analyzeOoxml(entries) {
  const warnings = [];
  const findings = [];
  const names = Object.keys(entries);
  const res = { parts: names.map((n) => ({ name: n, size: entries[n].length })), warnings, findings };
  // content types
  const ct = entries['[Content_Types].xml'];
  const contentTypes = { defaults: {}, overrides: {} };
  if (ct) {
    const xml = utf8(ct);
    for (const t of xmlFindTags(xml, 'Default')) contentTypes.defaults[(t.attrs.Extension || '').toLowerCase()] = t.attrs.ContentType;
    for (const t of xmlFindTags(xml, 'Override')) contentTypes.overrides[(t.attrs.PartName || '').replace(/^\//, '')] = t.attrs.ContentType;
  } else warnings.push('[Content_Types].xml is missing: not a valid OPC package.');
  res.contentTypes = contentTypes;
  const typeOf = (n) => contentTypes.overrides[n] || contentTypes.defaults[(n.split('.').pop() || '').toLowerCase()] || '';
  for (const p of res.parts) p.contentType = typeOf(p.name);
  // kind
  const main = Object.values(contentTypes.overrides).find((v) => /\.(main|document)\+xml|sheet\.main|presentation\.main|slideshow\.main|template\.main|addin\.main|macroEnabled\.main|sheet\.binary/i.test(v)) || '';
  const has = (re) => names.some((n) => re.test(n));
  res.mainContentType = main;
  res.kind = has(/^word\//) ? 'Word' : has(/^xl\//) ? 'Excel' : has(/^ppt\//) ? 'PowerPoint' : has(/^visio\//) ? 'Visio' : 'OPC package';
  res.macroEnabledType = /macroEnabled/i.test(main);
  // relationships
  const relationships = [];
  for (const n of names.filter((x) => /\.rels$/i.test(x))) {
    const xml = utf8(entries[n]);
    for (const t of xmlFindTags(xml, 'Relationship')) {
      const r = { source: relsSource(n), relsPart: n, id: t.attrs.Id, type: REL_NS_TAIL(t.attrs.Type), typeUri: t.attrs.Type, target: t.attrs.Target || '', external: (t.attrs.TargetMode || '').toLowerCase() === 'external' };
      relationships.push(r);
    }
  }
  res.relationships = relationships;
  res.external = relationships.filter((r) => r.external).map((r) => ({ ...r, ...classifyExternalRel({ Type: r.typeUri, Target: r.target }) }));
  // macro / activeX / customUI / embeddings
  res.vbaParts = names.filter((n) => /vbaProject\.bin$/i.test(n) || /vbaProject/i.test(typeOf(n)));
  res.vbaDataParts = names.filter((n) => /vbaData\.xml$/i.test(n));
  res.activeX = names.filter((n) => /\/activeX\/activeX\d*\.(xml|bin)$/i.test(n)).map((n) => {
    const o = { part: n, size: entries[n].length };
    if (/\.xml$/i.test(n)) { const t = xmlFindTags(utf8(entries[n]), 'ocx')[0]; if (t) { o.classid = (t.attrs['ax:classid'] || t.attrs.classid || '').replace(/[{}]/g, '').toUpperCase(); o.persistence = t.attrs['ax:persistence'] || t.attrs.persistence; } }
    return o;
  });
  res.customUI = names.filter((n) => /^customUI\/customUI(14)?\.xml$/i.test(n) || /customUI/i.test(typeOf(n))).map((n) => {
    const xml = utf8(entries[n]);
    const callbacks = [];
    const re = /\b(onLoad|onAction|getVisible|getEnabled|getLabel|loadImage|getContent)\s*=\s*"([^"]+)"/g;
    let m;
    while ((m = re.exec(xml))) callbacks.push({ attribute: m[1], macro: xmlUnescape(m[2]) });
    return { part: n, callbacks };
  });
  res.embeddings = names.filter((n) => /\/embeddings\//i.test(n)).map((n) => ({ part: n, size: entries[n].length, contentType: typeOf(n), magic: sniffMagic(entries[n]), hashes: hashes(entries[n]) }));
  res.encryptedParts = names.filter((n) => /EncryptionInfo|EncryptedPackage/i.test(n));
  // Word fields
  const fieldParts = names.filter((n) => /^word\/(document|header\d*|footer\d*|footnotes|endnotes|comments|glossary\/document)\.xml$/i.test(n));
  res.fields = [];
  for (const n of fieldParts) res.fields.push(...extractWordFields(utf8(entries[n]), n));
  // Spreadsheet external links / DDE
  res.externalLinks = [];
  res.ddeLinks = [];
  for (const n of names.filter((x) => /^xl\/externalLinks\/externalLink\d+\.(xml|bin)$/i.test(x))) {
    if (/\.xml$/i.test(n)) {
      const xml = utf8(entries[n]);
      for (const t of xmlFindTags(xml, 'ddeLink')) {
        const items = xmlFindTags(xml, 'ddeItem').map((i) => i.attrs.name).filter(Boolean);
        res.ddeLinks.push({ part: n, service: t.attrs.ddeService, topic: t.attrs.ddeTopic, items, command: `${t.attrs.ddeService || ''} ${t.attrs.ddeTopic || ''}`.trim() });
      }
      for (const t of xmlFindTags(xml, 'oleLink')) res.externalLinks.push({ part: n, kind: 'OLE link', progId: t.attrs.progId, rid: t.attrs['r:id'] });
      if (xmlFindTags(xml, 'externalBook').length) res.externalLinks.push({ part: n, kind: 'external workbook' });
    } else {
      // XLSB external link part: BrtBeginSupBook (0x168): sbt u16 (0 workbook, 1 DDE, 2 OLE), XLWideString x2
      const recs = biff12Records(entries[n], warnings);
      const sup = recs.find((r) => r.type === 0x168);
      if (sup) {
        const sbt = sup.data[0] | (sup.data[1] << 8);
        const s1 = xlWide(sup.data, 2);
        const s2 = s1.next < sup.data.length ? xlWide(sup.data, s1.next) : { str: '' };
        if (sbt === 1) res.ddeLinks.push({ part: n, service: s1.str, topic: s2.str, items: [], command: `${s1.str} ${s2.str}`.trim() });
        else res.externalLinks.push({ part: n, kind: sbt === 2 ? 'OLE link' : 'external workbook', progId: sbt === 2 ? s1.str : undefined, target: s1.str });
      } else res.externalLinks.push({ part: n, kind: 'external link (binary, no SupBook record)' });
    }
  }
  // properties
  if (entries['docProps/core.xml']) res.coreProps = strip(parseCore(utf8(entries['docProps/core.xml'])));
  if (entries['docProps/app.xml']) res.appProps = strip(parseApp(utf8(entries['docProps/app.xml'])));
  if (entries['docProps/custom.xml']) {
    const xml = utf8(entries['docProps/custom.xml']);
    const out = {};
    const re = /<(?:\w+:)?property\b([^>]*)>([\s\S]*?)<\/(?:\w+:)?property>/g;
    let m;
    while ((m = re.exec(xml))) { const a = xmlAttrs(m[1]); out[a.name || '?'] = xmlUnescape(m[2].replace(/<[^>]+>/g, '')); }
    res.customProps = out;
  }
  // settings: attachedTemplate is referenced via settings.xml.rels already; also note docVars / mail merge data source
  const settings = entries['word/settings.xml'] ? utf8(entries['word/settings.xml']) : '';
  if (settings && /<w:mailMerge\b/.test(settings)) {
    const ds = /<w:query\s+w:val="([^"]*)"/.exec(settings);
    res.mailMerge = { present: true, query: ds ? xmlUnescape(ds[1]) : '' };
  }
  // findings
  for (const e of res.external) {
    if (e.category === 'Hyperlink' && e.severity === 'info') continue;
    findings.push({ severity: e.severity, title: e.category, detail: `${e.target} (relationship ${e.id} in ${e.relsPart})` + (e.note ? ' - ' + e.note : '') });
  }
  const hyper = res.external.filter((e) => e.category === 'Hyperlink' && e.severity === 'info');
  if (hyper.length) findings.push({ severity: 'info', title: `${hyper.length} external hyperlink(s)`, detail: hyper.map((h) => h.target).join(' | ') });
  if (res.vbaParts.length) findings.push({ severity: 'medium', title: 'VBA project present', detail: res.vbaParts.join(', ') });
  if (res.vbaParts.length && !res.macroEnabledType && main) findings.push({ severity: 'high', title: 'VBA project inside a non macro-enabled document type', detail: `Main content type ${main}` });
  if (res.activeX.length) findings.push({ severity: 'medium', title: `${res.activeX.length} ActiveX control part(s)`, detail: res.activeX.map((a) => a.part + (a.classid ? ` {${a.classid}}` : '')).join(', ') });
  for (const c of res.customUI) if (c.callbacks.some((x) => x.attribute === 'onLoad')) findings.push({ severity: 'medium', title: 'Ribbon customUI onLoad callback (runs a macro when the document opens)', detail: c.callbacks.filter((x) => x.attribute === 'onLoad').map((x) => x.macro).join(', ') });
  for (const f of res.fields) if (f.severity !== 'info') findings.push({ severity: f.severity, title: `Word field ${f.kind}`, detail: `${f.instruction.trim()} (${f.part})` });
  for (const d of res.ddeLinks) findings.push({ severity: 'high', title: 'DDE link in spreadsheet', detail: `${d.command}${d.items && d.items.length ? ' items: ' + d.items.join(', ') : ''} (${d.part})${d.heuristic ? ' [heuristic]' : ''}` });
  for (const l of res.externalLinks) findings.push({ severity: l.kind === 'OLE link' ? 'high' : 'low', title: `Spreadsheet ${l.kind}`, detail: `${l.part}${l.progId ? ' progId ' + l.progId : ''}` });
  if (res.embeddings.length) findings.push({ severity: 'low', title: `${res.embeddings.length} embedded part(s)`, detail: res.embeddings.map((e) => `${e.part} (${e.magic})`).join(', ') });
  if (res.encryptedParts.length) findings.push({ severity: 'medium', title: 'Encryption parts inside the package', detail: res.encryptedParts.join(', ') });
  return res;
}

/** Word 2003 XML / Flat OPC / SpreadsheetML 2003 (single XML file) field and DDE scan. */
export function analyzeOfficeXml(text) {
  const res = { flavor: 'XML', fields: [], ddeLinks: [], findings: [], binaryParts: [] };
  if (/<w:wordDocument\b/.test(text)) res.flavor = 'Word 2003 XML';
  else if (/<pkg:package\b/.test(text)) res.flavor = 'Flat OPC (Word/PowerPoint XML package)';
  else if (/urn:schemas-microsoft-com:office:spreadsheet/.test(text)) res.flavor = 'SpreadsheetML 2003';
  res.fields = extractWordFields(text, '(xml)');
  // SpreadsheetML: ss:Formula="=cmd|' /c calc'!A0"
  const re = /\bss:Formula\s*=\s*"([^"]*)"/g;
  let m;
  while ((m = re.exec(text))) {
    const f = xmlUnescape(m[1]);
    const dm = /^[=+\-@]?\s*([^|'"]+?)\|\s*('(?:[^']|'')*'|[^!]*)!?(.*)$/.exec(f);
    if (dm) res.ddeLinks.push({ formula: f, service: dm[1].trim(), topic: dm[2], item: dm[3], command: `${dm[1].trim()} ${dm[2]}` });
  }
  for (const t of xmlFindTags(text, 'binaryData')) res.binaryParts.push(t.attrs);
  if (/<pkg:part\b[^>]*vbaProject/i.test(text)) res.findings.push({ severity: 'medium', title: 'VBA project embedded in Flat OPC XML', detail: 'pkg:part with vbaProject content' });
  for (const f of res.fields) if (f.severity !== 'info') res.findings.push({ severity: f.severity, title: `Word field ${f.kind}`, detail: f.instruction.trim() });
  for (const d of res.ddeLinks) res.findings.push({ severity: 'high', title: 'DDE formula in spreadsheet XML', detail: d.formula });
  return res;
}

/** DDE formulas in CSV / plain text spreadsheets (cells such as =cmd|' /c calc'!A0). */
export function scanTextDde(text) {
  const out = [];
  const re = /(?:^|[,;\t\n\r])\s*"?([=+\-@][^,;\t\r\n"]*?\|[^,;\t\r\n]*)/g;
  let m;
  while ((m = re.exec(text))) {
    const f = m[1].replace(/"$/, '');
    const dm = /^[=+\-@]+\s*([^|'"]+?)\|\s*('(?:[^']|'')*'|[^!]*)!?(.*)$/.exec(f);
    if (dm) out.push({ formula: f, service: dm[1].trim(), topic: dm[2], item: dm[3], command: `${dm[1].trim()} ${dm[2]}` });
  }
  return out;
}
