/**
 * PDF triage (category 'document_analysis'): keyword counting, tolerant object
 * parsing, JavaScript / action / embedded file extraction, metadata,
 * encryption summary and empty-user-password decryption. Static only.
 */

import { parsePdf, eofMarkers, isDict, isRef, isName, isStr, serialize, pdfTextString, decodeStream } from './pdfCore.js';
import {
  inputBytes, safeReport, title, section, kv, fmtSize, hashes, sniffMagic, toDataUrl, latin1, utf8,
  pushWarnings, pushFindings, classifyName, printable, hexdump,
} from './triageUtils.js';
import { guardOps } from './triageUtils.js';

// ---------------------------------------------------------------------------
// 1. keyword triage (same tokenisation rules as the classic PDF keyword scanner:
//    words are runs of [A-Za-z0-9], a preceding '/' makes them names, '#xx'
//    escapes inside names are decoded and counted separately)
// ---------------------------------------------------------------------------
export const PDF_KEYWORDS = ['obj', 'endobj', 'stream', 'endstream', 'xref', 'trailer', 'startxref', '/Page', '/Encrypt', '/ObjStm', '/JS', '/JavaScript', '/AA', '/OpenAction', '/AcroForm', '/JBIG2Decode', '/RichMedia', '/Launch', '/EmbeddedFile', '/XFA', '/URI', '/GoToR', '/GoToE', '/SubmitForm'];

function isWordByte(c) { return (c >= 48 && c <= 57) || (c >= 65 && c <= 90) || (c >= 97 && c <= 122) || c === 0xdf; }
function isHexB(c) { return (c >= 48 && c <= 57) || (c >= 65 && c <= 70) || (c >= 97 && c <= 102); }

export function pdfKeywordCounts(bytes) {
  const counts = {};
  for (const k of PDF_KEYWORDS) counts[k] = { count: 0, obfuscated: 0 };
  const allNames = {};
  // header (relaxed: within the first 1024 bytes)
  const head = latin1(bytes, 0, Math.min(1024, bytes.length));
  const hi = head.indexOf('%PDF');
  let header = null, start = 0;
  if (hi >= 0) {
    let end = hi + 4;
    for (; end < hi + 14 && end < bytes.length; end++) if (bytes[end] === 10 || bytes[end] === 13) break;
    header = head.slice(hi, end);
    start = end;
  }
  let word = '', hexcode = false, slash = '';
  const flush = () => {
    if (word !== '') {
      const k = slash + word;
      if (counts[k]) { counts[k].count++; if (hexcode) counts[k].obfuscated++; }
      if (slash === '/') { const a = allNames[k] || (allNames[k] = { count: 0, obfuscated: 0 }); a.count++; if (hexcode) a.obfuscated++; }
    }
    word = ''; hexcode = false;
  };
  for (let i = start; i < bytes.length; i++) {
    const c = bytes[i];
    if (isWordByte(c)) { word += String.fromCharCode(c); continue; }
    if (slash === '/' && c === 0x23) {
      if (i + 2 < bytes.length && isHexB(bytes[i + 1]) && isHexB(bytes[i + 2])) {
        word += String.fromCharCode(parseInt(String.fromCharCode(bytes[i + 1], bytes[i + 2]), 16));
        hexcode = true; i += 2; continue;
      }
      flush();
      continue;
    }
    flush();
    slash = c === 0x2f ? '/' : '';
  }
  flush();
  // %%EOF markers and bytes after the last one (EOL right after the marker is not counted)
  const eofs = eofMarkers(bytes);
  let after = 0;
  if (eofs.length) {
    let p = eofs[eofs.length - 1] + 5;
    if (bytes[p] === 0x0d) p++;
    if (bytes[p] === 0x0a) p++;
    after = Math.max(0, bytes.length - p);
  }
  return { header, headerOffset: hi, counts, allNames, eofCount: eofs.length, eofOffsets: eofs, bytesAfterLastEof: after };
}

// ---------------------------------------------------------------------------
// 2. structural analysis
// ---------------------------------------------------------------------------
const AA_KEYS = { O: 'page open', C: 'page close', K: 'keystroke', F: 'format', V: 'validate', Ca: 'calculate', WC: 'document will close', WS: 'document will save', DS: 'document did save', WP: 'document will print', DP: 'document did print', PO: 'page opened (annotation)', PC: 'page closed (annotation)', PV: 'page visible', PI: 'page invisible', E: 'cursor enter', X: 'cursor exit', D: 'mouse down', U: 'mouse up', Fo: 'focus', Bl: 'blur' };
const EXPLOIT_JS = [
  [/util\s*\.\s*printf/i, 'util.printf (historic overflow)'], [/Collab\s*\.\s*(getIcon|collectEmailInfo)/i, 'Collab.getIcon / collectEmailInfo (historic overflow)'],
  [/getAnnots/i, 'getAnnots (historic use-after-free)'], [/spell\s*\.\s*customDictionaryOpen/i, 'spell.customDictionaryOpen (historic overflow)'],
  [/media\s*\.\s*newPlayer/i, 'media.newPlayer (historic use-after-free)'], [/\.\s*exportDataObject/i, 'exportDataObject (drops embedded file to disk)'],
  [/app\s*\.\s*launchURL/i, 'app.launchURL'], [/submitForm/i, 'submitForm'], [/importDataObject/i, 'importDataObject'],
];

function textOf(v, resolve, model) {
  v = resolve(v);
  if (isStr(v)) return pdfTextString(v.b);
  if (isName(v)) return v.v;
  if (typeof v === 'number' || typeof v === 'boolean') return String(v);
  if (isDict(v)) {
    // file specification
    const f = resolve(v.d.UF) || resolve(v.d.F) || resolve(v.d.DOS) || resolve(v.d.Unix);
    if (f !== undefined && f !== v) return textOf(f, resolve, model);
  }
  return v === null || v === undefined ? '' : serialize(v);
}

function streamText(rec, model) {
  const st = model.getStream(rec);
  if (!st) return { text: '', error: 'no stream' };
  const d = st.data;
  if (d.length >= 2 && ((d[0] === 0xfe && d[1] === 0xff) || (d[0] === 0xff && d[1] === 0xfe))) return { text: pdfTextString(d), error: st.error };
  return { text: utf8(d).includes('�') ? latin1(d) : utf8(d), error: st.error };
}

export function analyzePdf(bytes) {
  const model = parsePdf(bytes);
  const { resolve } = model;
  const res = {
    version: model.version, headerOffset: model.headerOffset, size: bytes.length, objectCount: model.objects.size, warnings: model.warnings,
    javascript: [], actions: [], uris: [], launches: [], embeddedFiles: [], info: {}, xmp: null, pageCount: null,
    encryption: null, forms: { acroForm: false, xfa: false, xfaSize: 0, fields: 0 }, objStms: model.objStms,
    xrefTables: model.xrefTables, xrefStreams: model.xrefStreams, trailers: model.trailers.length, duplicates: model.duplicates,
    findings: [], obfuscatedNames: [], model,
  };
  const trailer = model.trailer;
  // encryption
  if (model.decryptor) {
    res.encryption = { ...model.decryptor.summary, decrypted: !!model.decryptor.ok, reason: model.decryptor.reason || '' };
  }
  // info dictionary
  const info = resolve(trailer.d.Info);
  if (isDict(info)) for (const [k, v] of Object.entries(info.d)) if (k !== '__obf') res.info[k] = textOf(v, resolve, model);
  // catalog / pages
  const root = resolve(trailer.d.Root);
  let pageObjs = 0;
  const seenJS = new Set();
  const efNames = new Map(); // stream key -> [{name, desc, filespecObj}]
  const addAction = (a) => { res.actions.push(a); };

  const handled = new Set();
  const standalone = [];
  const handleAction = (act, where, trigger, objKey) => {
    if (!isDict(act)) return;
    if (handled.has(act)) return;
    handled.add(act);
    const S = resolve(act.d.S);
    const type = isName(S) ? S.v : (act.d.JS !== undefined ? 'JavaScript' : '?');
    let target = '';
    if (type === 'JavaScript' || act.d.JS !== undefined) {
      const js = act.d.JS;
      const jsr = resolve(js);
      let code = '', src = '', err = null;
      if (isRef(js) && model.objects.get(js.n + ' ' + js.g) && model.objects.get(js.n + ' ' + js.g).stream) {
        const r = streamText(model.objects.get(js.n + ' ' + js.g), model); code = r.text; err = r.error; src = 'stream ' + js.n + ' ' + js.g;
      } else if (isStr(jsr)) { code = pdfTextString(jsr.b); src = isRef(js) ? 'string object ' + js.n + ' ' + js.g : 'inline string'; }
      const id = objKey + '|' + src + '|' + code.length;
      if (!seenJS.has(id)) { seenJS.add(id); res.javascript.push({ object: objKey, where, trigger, source: src, code, error: err }); }
      target = code.length + ' chars of JavaScript';
    }
    if (type === 'URI') { target = textOf(act.d.URI, resolve, model); res.uris.push({ object: objKey, uri: target, trigger }); }
    if (type === 'Launch') {
      const win = resolve(act.d.Win);
      const l = { object: objKey, trigger, file: textOf(act.d.F, resolve, model) };
      if (isDict(win)) { l.file = l.file || textOf(win.d.F, resolve, model); l.params = textOf(win.d.P, resolve, model); l.operation = textOf(win.d.O, resolve, model); l.directory = textOf(win.d.D, resolve, model); }
      for (const os of ['Mac', 'Unix']) if (act.d[os] !== undefined) l[os.toLowerCase()] = textOf(act.d[os], resolve, model);
      res.launches.push(l);
      target = [l.file, l.params].filter(Boolean).join(' ');
    }
    if (type === 'GoToR' || type === 'GoToE' || type === 'SubmitForm' || type === 'ImportData' || type === 'Thread' || type === 'Sound' || type === 'Movie') target = textOf(act.d.F, resolve, model);
    if (type === 'GoTo') target = serialize(act.d.D !== undefined ? act.d.D : null);
    if (type === 'Named') target = textOf(act.d.N, resolve, model);
    if (type === 'Rendition' && act.d.JS !== undefined) target = 'rendition with JavaScript';
    if (type === 'Hide') target = serialize(act.d.T !== undefined ? act.d.T : null);
    addAction({ object: objKey, type, trigger, where, target });
    // chained /Next actions
    let next = act.d.Next;
    const nexts = Array.isArray(next) ? next : next ? [next] : [];
    for (const n of nexts) { const nd = resolve(n); if (isDict(nd) && nd !== act) handleAction(nd, where + ' > Next', trigger, isRef(n) ? n.n + ' ' + n.g : objKey); }
  };

  const walk = (v, objKey, path, depth, seen) => {
    if (depth > 40 || v === null || typeof v !== 'object') return;
    if (Array.isArray(v)) { v.forEach((x, i) => walk(x, objKey, path + '[' + i + ']', depth + 1, seen)); return; }
    if (!isDict(v)) return;
    const d = v.d;
    if (d.__obf) for (const raw of d.__obf) res.obfuscatedNames.push({ object: objKey, raw });
    const typ = resolve(d.Type);
    if (isName(typ, 'Page')) pageObjs++;
    // trigger keys
    if (d.OpenAction !== undefined) {
      const oa = resolve(d.OpenAction);
      if (isDict(oa)) handleAction(oa, path + '/OpenAction', 'document open (OpenAction)', isRef(d.OpenAction) ? d.OpenAction.n + ' ' + d.OpenAction.g : objKey);
      else if ((oa === null || oa === undefined) && isRef(d.OpenAction)) {
        const rk = d.OpenAction.n + ' ' + d.OpenAction.g;
        const why = model.objects.has(rk) ? 'object ' + rk + ' is null' : 'object ' + rk + ' does not exist';
        addAction({ object: objKey, type: 'dangling reference', trigger: 'document open (OpenAction)', where: path + '/OpenAction', target: 'reference ' + rk + ' R resolves to nothing (' + why + ')', dangling: rk });
      } else addAction({ object: objKey, type: 'GoTo (destination)', trigger: 'document open (OpenAction)', where: path + '/OpenAction', target: serialize(oa) });
    }
    if (d.AA !== undefined) {
      const aa = resolve(d.AA);
      if (isDict(aa)) for (const [k, av] of Object.entries(aa.d)) {
        if (k === '__obf') continue;
        const rv = resolve(av);
        if ((rv === null || rv === undefined) && isRef(av)) {
          const rk = av.n + ' ' + av.g;
          addAction({ object: objKey, type: 'dangling reference', trigger: 'additional action: ' + (AA_KEYS[k] || k), where: path + '/AA/' + k, target: 'reference ' + rk + ' R resolves to nothing (' + (model.objects.has(rk) ? 'object ' + rk + ' is null' : 'object ' + rk + ' does not exist') + ')', dangling: rk });
          continue;
        }
        handleAction(rv, path + '/AA/' + k, 'additional action: ' + (AA_KEYS[k] || k), isRef(av) ? av.n + ' ' + av.g : objKey);
      }
    }
    if (d.A !== undefined) { const a = resolve(d.A); handleAction(a, path + '/A', isName(resolve(d.Subtype)) ? 'annotation ' + resolve(d.Subtype).v + ' activation' : 'activation', isRef(d.A) ? d.A.n + ' ' + d.A.g : objKey); }
    if (path === '' && ((d.S !== undefined && isName(resolve(d.S)) && (d.JS !== undefined || d.URI !== undefined || d.F !== undefined || d.Win !== undefined)) || (d.JS !== undefined && d.S === undefined))) standalone.push([v, objKey]);
    // file specs with embedded files
    if (d.EF !== undefined) {
      const ef = resolve(d.EF);
      const name = textOf(d.UF !== undefined ? d.UF : d.F, resolve, model);
      if (isDict(ef)) for (const k of ['UF', 'F', 'DOS', 'Mac', 'Unix']) {
        const r = ef.d[k];
        if (isRef(r)) { const key = r.n + ' ' + r.g; if (!efNames.has(key)) efNames.set(key, { name, desc: textOf(d.Desc, resolve, model), filespec: objKey }); }
      }
    }
    for (const [k, x] of Object.entries(d)) {
      if (k === '__obf' || k === 'OpenAction' || k === 'AA' || k === 'A' || k === 'Parent' || k === 'P') continue;
      if (isRef(x)) continue; // referenced objects are visited on their own
      walk(x, objKey, path + '/' + k, depth + 1, seen);
    }
  };
  for (const key of model.order) {
    const rec = model.objects.get(key);
    walk(rec.value, key, '', 0);
  }
  // action objects not reached from any trigger (orphans, named JavaScript tree entries, ...)
  for (const [v, key] of standalone) if (!handled.has(v)) handleAction(v, '(object)', v.d.S === undefined ? 'JavaScript dictionary' : 'not referenced by a trigger', key);
  // JavaScript in the names tree: any /Names array under /JavaScript pairs already handled via actions dicts.
  // streams explicitly typed or referenced as JavaScript
  if (isDict(root)) {
    const pages = resolve(root.d.Pages);
    if (isDict(pages) && typeof resolve(pages.d.Count) === 'number') res.pageCount = resolve(pages.d.Count);
    const af = resolve(root.d.AcroForm);
    if (isDict(af)) {
      res.forms.acroForm = true;
      const fields = resolve(af.d.Fields);
      res.forms.fields = Array.isArray(fields) ? fields.length : 0;
      const xfa = af.d.XFA;
      if (xfa !== undefined) {
        res.forms.xfa = true;
        const parts = Array.isArray(resolve(xfa)) ? resolve(xfa) : [xfa];
        let total = 0;
        const texts = [];
        for (const p of parts) if (isRef(p)) { const r = model.objects.get(p.n + ' ' + p.g); if (r && r.stream) { const t = streamText(r, model).text; total += t.length; texts.push(t); } }
        res.forms.xfaSize = total;
        res.forms.xfaText = texts.join('');
        if (/<script[\s>]/i.test(res.forms.xfaText)) {
          const re = /<script[^>]*>([\s\S]*?)<\/script>/gi; let m;
          while ((m = re.exec(res.forms.xfaText)) !== null) res.javascript.push({ object: 'XFA', where: 'XFA form', trigger: 'XFA event script', source: 'XFA stream', code: m[1] });
        }
      }
    }
  }
  if (res.pageCount === null) res.pageCount = pageObjs;
  res.pageObjects = pageObjs;
  // embedded files
  let idx = 0;
  for (const key of model.order) {
    const rec = model.objects.get(key);
    if (!rec.stream || !isDict(rec.value)) continue;
    const isEF = isName(resolve(rec.value.d.Type), 'EmbeddedFile') || efNames.has(key);
    if (!isEF) continue;
    const st = model.getStream(rec);
    const data = st ? st.data : new Uint8Array(0);
    const meta = efNames.get(key) || {};
    const params = resolve(rec.value.d.Params);
    const subtype = resolve(rec.value.d.Subtype);
    const magic = sniffMagic(data);
    const cls = classifyName(meta.name || '');
    res.embeddedFiles.push({
      index: idx++, object: key, name: meta.name || '', description: meta.desc || '', filespec: meta.filespec || null,
      declaredSize: isDict(params) && typeof resolve(params.d.Size) === 'number' ? resolve(params.d.Size) : null,
      subtype: isName(subtype) ? subtype.v : null, size: data.length, filters: st ? st.filters : [], decodeError: st ? st.error : null,
      ...hashes(data), magic, nameFlags: cls.flags, data,
    });
  }
  // XMP metadata
  for (const key of model.order) {
    const rec = model.objects.get(key);
    if (!rec.stream || !isDict(rec.value) || !isName(resolve(rec.value.d.Type), 'Metadata')) continue;
    const xml = streamText(rec, model).text;
    res.xmp = { object: key, fields: parseXmp(xml), raw: xml };
    break;
  }
  // stream decode errors
  res.streamErrors = [];
  for (const key of model.order) {
    const rec = model.objects.get(key);
    if (!rec.stream) continue;
    const st = model.getStream(rec);
    if (st && st.error && !/image codec/.test(st.error)) res.streamErrors.push(key + ': ' + st.error);
  }
  // superseded objects: earlier revisions and object-stream copies shadowed by
  // another definition. Viewers that follow the xref use only the current
  // definition, but parsers differ, and hidden content there is a known trick.
  res.superseded = [];
  for (const sv of model.superseded || []) {
    const v = sv.rec.value;
    const content = [];
    const inspect = (x, depth) => {
      if (depth > 20 || x === null || typeof x !== 'object') return;
      if (Array.isArray(x)) { for (const y of x) inspect(y, depth + 1); return; }
      if (!isDict(x)) return;
      const dd = x.d;
      const S = isName(dd.S) ? dd.S.v : null;
      if (dd.JS !== undefined) {
        const js = isStr(dd.JS) ? pdfTextString(dd.JS.b) : null;
        content.push({ kind: 'JavaScript', detail: js !== null ? js : 'in ' + serialize(dd.JS), code: js });
      } else if (S === 'JavaScript') content.push({ kind: 'JavaScript', detail: 'action without a /JS entry' });
      if (S === 'Launch') content.push({ kind: 'Launch', detail: textOf(dd.F, resolve, model) || serialize(dd.Win !== undefined ? dd.Win : null) });
      if (S === 'URI') content.push({ kind: 'URI', detail: textOf(dd.URI, resolve, model) });
      if (S === 'SubmitForm' || S === 'GoToR' || S === 'GoToE' || S === 'ImportData') content.push({ kind: S, detail: textOf(dd.F, resolve, model) });
      if (dd.EF !== undefined || isName(dd.Type, 'EmbeddedFile')) content.push({ kind: 'EmbeddedFile', detail: textOf(dd.UF !== undefined ? dd.UF : dd.F, resolve, model) || 'embedded file stream' });
      for (const [k, y] of Object.entries(dd)) if (k !== '__obf' && k !== 'JS') inspect(y, depth + 1);
    };
    inspect(v, 0);
    if (sv.rec.stream && sv.rec.stream.raw && isDict(v) && !isName(v.d.Type, 'XRef') && !isName(v.d.Type, 'ObjStm')) {
      try {
        const st = decodeStream(sv.rec.stream.raw, v, resolve);
        const t = latin1(st.data, 0, Math.min(st.data.length, 1 << 20));
        if (/\b(app\.alert|this\.exportDataObject|eval\s*\(|unescape\s*\(|String\.fromCharCode|util\.printf|app\.launchURL)/.test(t)) content.push({ kind: 'JavaScript', detail: 'stream that looks like JavaScript (' + st.data.length + ' bytes)', code: t });
      } catch { /* ignore */ }
    }
    if (content.length) res.superseded.push({ object: sv.key, reason: sv.reason, content });
  }
  buildPdfFindings(res, bytes);
  return res;
}

function parseXmp(xml) {
  const out = {};
  const tags = ['dc:creator', 'dc:title', 'dc:description', 'dc:format', 'xmp:CreatorTool', 'xmp:CreateDate', 'xmp:ModifyDate', 'xmp:MetadataDate', 'pdf:Producer', 'pdf:Keywords', 'pdf:PDFVersion', 'xmpMM:DocumentID', 'xmpMM:InstanceID', 'pdfx:SourceModified', 'photoshop:AuthorsPosition'];
  for (const t of tags) {
    const esc = t.replace(':', '\\:');
    let m = new RegExp('<' + esc + '(?:\\s[^>]*)?>([\\s\\S]*?)</' + esc + '>').exec(xml);
    if (m) {
      const lis = [...m[1].matchAll(/<rdf:li[^>]*>([\s\S]*?)<\/rdf:li>/g)].map((x) => x[1].trim());
      out[t] = decodeXml(lis.length ? lis.join('; ') : m[1].replace(/<[^>]+>/g, '').trim());
      continue;
    }
    m = new RegExp('\\s' + esc + '\\s*=\\s*"([^"]*)"').exec(xml) || new RegExp('\\s' + esc + "\\s*=\\s*'([^']*)'").exec(xml);
    if (m) out[t] = decodeXml(m[1]);
  }
  return out;
}

function decodeXml(s) { return s.replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&quot;/g, '"').replace(/&apos;/g, "'").replace(/&#x([0-9a-f]+);/gi, (_, h) => String.fromCodePoint(parseInt(h, 16))).replace(/&#(\d+);/g, (_, d) => String.fromCodePoint(+d)).replace(/&amp;/g, '&'); }

// names whose presence triage cares about; hex-escaping these is evasive
const TRIAGE_NAMES = new Set(['JS', 'JavaScript', 'OpenAction', 'AA', 'Launch', 'EmbeddedFile', 'EmbeddedFiles', 'URI', 'SubmitForm', 'GoToR', 'GoToE', 'RichMedia', 'XFA',
  'ObjStm', 'AcroForm', 'JBIG2Decode', 'Encrypt', 'Names', 'ImportData', 'Rendition', 'Action', 'S', 'F', 'EF', 'Filter', 'FlateDecode', 'ASCIIHexDecode', 'ASCII85Decode']);

function buildPdfFindings(res, bytes) {
  const F = res.findings;
  const kw = pdfKeywordCounts(bytes);
  res.keywords = kw;
  const autoTriggers = res.actions.filter((a) => /OpenAction|page open|page opened|page visible|document/.test(a.trigger));
  const autoJS = autoTriggers.filter((a) => a.type === 'JavaScript' || /JavaScript/.test(a.target));
  if (autoJS.length) F.push({ severity: 'high', message: 'JavaScript runs automatically (' + autoJS.map((a) => a.trigger + ' in object ' + a.object).join('; ') + ')' });
  else if (res.javascript.length) F.push({ severity: 'medium', message: res.javascript.length + ' JavaScript block(s) present' });
  if (res.launches.length) F.push({ severity: 'high', message: 'Launch action(s) start external programs: ' + res.launches.map((l) => [l.file, l.params].filter(Boolean).join(' ')).join(' | ') });
  for (const e of res.embeddedFiles) {
    if (e.magic.kind === 'executable' || e.nameFlags.includes('executable')) F.push({ severity: 'critical', message: 'embedded executable: ' + (e.name || 'object ' + e.object) + ' (' + e.magic.label + ')' });
    else if (e.magic.kind === 'script' || e.nameFlags.includes('script')) F.push({ severity: 'high', message: 'embedded script or shortcut: ' + (e.name || 'object ' + e.object) });
    else if (e.magic.kind === 'archive' || e.magic.label.startsWith('OLE2') || /macro|docm|xlsm/i.test(e.name)) F.push({ severity: 'medium', message: 'embedded container/document: ' + (e.name || 'object ' + e.object) + ' (' + e.magic.label + ')' });
    else F.push({ severity: 'low', message: 'embedded file: ' + (e.name || 'object ' + e.object) + ' (' + e.magic.label + ', ' + e.size + ' bytes)' });
    if (e.nameFlags.includes('double extension')) F.push({ severity: 'high', message: 'embedded file name uses a double extension: ' + e.name });
  }
  if (res.embeddedFiles.length && res.javascript.some((j) => /exportDataObject/i.test(j.code))) F.push({ severity: 'critical', message: 'JavaScript exports an embedded file to disk (exportDataObject)' });
  const obfNames = Object.entries(kw.allNames).filter(([, v]) => v.obfuscated);
  const obfKey = obfNames.filter(([k]) => TRIAGE_NAMES.has(k.replace(/^\//, '')));
  const obfOther = obfNames.filter(([k]) => !TRIAGE_NAMES.has(k.replace(/^\//, '')));
  if (obfKey.length) F.push({ severity: 'medium', message: 'triage-relevant name(s) obfuscated with #xx hex escapes, a known way to hide them from keyword scanners: ' + obfKey.map(([k, v]) => k + ' x' + v.obfuscated).join(', ') });
  if (obfOther.length) F.push({ severity: 'info', message: obfOther.reduce((s, [, v]) => s + v.obfuscated, 0) + ' other name(s) contain #xx hex escapes (common for names with spaces or non-ASCII characters, e.g. font names): ' + obfOther.map(([k, v]) => k + ' x' + v.obfuscated).join(', ') });
  // data before the header: polyglot when it carries another file signature
  if (res.headerOffset > 0) {
    const pre = bytes.subarray(0, res.headerOffset);
    const mg = sniffMagic(pre);
    if (!['empty', 'text', 'unknown'].includes(mg.kind)) F.push({ severity: 'high', message: 'polyglot: the file starts with a ' + mg.label + ' signature, ' + res.headerOffset + ' bytes before the %PDF header (readers accept a header up to 1024 bytes in, so the same file can be valid as both formats)' });
    else F.push({ severity: 'low', message: res.headerOffset + ' bytes before the %PDF header (' + mg.label + ')' });
  }
  for (const a of res.actions.filter((x) => x.dangling)) F.push({ severity: 'low', message: a.trigger + ' in object ' + a.object + ' is a dangling reference: ' + a.target + (res.superseded.some((sv) => sv.object === a.dangling) ? '; a superseded copy of that object has content (see below)' : '') });
  for (const sv of res.superseded) {
    const kinds = [...new Set(sv.content.map((c) => c.kind))];
    const sev = kinds.some((k) => k === 'JavaScript' || k === 'Launch' || k === 'EmbeddedFile') ? 'medium' : 'low';
    F.push({ severity: sev, message: kinds.join(', ') + ' present in a superseded object ' + sv.object + ' (' + sv.reason + '); viewers following the cross-reference table use the current definition, other parsers may not' });
  }
  if (kw.bytesAfterLastEof > 0) {
    const tail = bytes.subarray(bytes.length - kw.bytesAfterLastEof);
    const nonWs = Array.from(tail).some((c) => ![0, 9, 10, 13, 32].includes(c));
    if (nonWs) F.push({ severity: kw.bytesAfterLastEof > 1024 ? 'high' : 'medium', message: kw.bytesAfterLastEof + ' bytes after the last %%EOF (' + sniffMagic(tail).label + ')' });
  }
  if (kw.eofCount > 1) F.push({ severity: 'info', message: kw.eofCount + ' %%EOF markers: ' + (kw.eofCount - 1) + ' incremental update(s)' });
  for (const j of res.javascript) for (const [re, label] of EXPLOIT_JS) if (re.test(j.code)) F.push({ severity: 'high', message: 'JavaScript in ' + j.object + ' uses ' + label });
  for (const j of res.javascript) if (/\beval\s*\(|unescape\s*\(|String\.fromCharCode|%u[0-9a-f]{4}/i.test(j.code)) { F.push({ severity: 'medium', message: 'JavaScript in ' + j.object + ' uses obfuscation primitives (eval / unescape / fromCharCode / %u escapes)' }); break; }
  if (kw.counts['/JBIG2Decode'].count) F.push({ severity: 'low', message: '/JBIG2Decode filter present (historically exploited codec)' });
  if (kw.counts['/RichMedia'].count) F.push({ severity: 'medium', message: '/RichMedia (embedded Flash / media) present' });
  if (res.forms.xfa) F.push({ severity: 'low', message: 'XFA form present (' + res.forms.xfaSize + ' chars)' });
  const submits = res.actions.filter((a) => a.type === 'SubmitForm');
  if (submits.length) F.push({ severity: 'medium', message: 'SubmitForm action(s) send form data to: ' + submits.map((a) => a.target).join(', ') });
  const remote = res.actions.filter((a) => a.type === 'GoToR' || a.type === 'GoToE');
  if (remote.length) F.push({ severity: 'medium', message: 'remote / embedded go-to action(s): ' + remote.map((a) => a.type + ' ' + a.target).join(', ') });
  if (res.uris.length) F.push({ severity: 'info', message: res.uris.length + ' URI action(s)' });
  if (res.encryption) F.push({ severity: res.encryption.decrypted ? 'info' : 'medium', message: 'document is encrypted (' + res.encryption.algorithm + ')' + (res.encryption.decrypted ? ', decrypted with the empty user password' : ': ' + res.encryption.reason) });
  if (res.objStms.length) F.push({ severity: 'info', message: res.objStms.length + ' object stream(s) (objects hidden from plain-text scanning; expanded here)' });
  if (res.duplicates.length) F.push({ severity: 'info', message: 'objects redefined (incremental updates or shadowing): ' + res.duplicates.join(', ') });
}

// ---------------------------------------------------------------------------
// reports
// ---------------------------------------------------------------------------
function notPdf(bytes) {
  const h = latin1(bytes, 0, Math.min(1024, bytes.length));
  return h.indexOf('%PDF') < 0 && !/\d+\s+\d+\s+obj/.test(latin1(bytes, 0, Math.min(bytes.length, 65536)));
}

export function pdfTriage(input) {
  return safeReport(() => {
    const r = inputBytes(input); if (r.error) return r.error;
    const b = r.bytes;
    if (notPdf(b)) return 'Error: input does not look like a PDF (no %PDF header and no indirect objects).';
    const k = pdfKeywordCounts(b);
    const L = [];
    title(L, 'PDF Keyword Triage');
    kv(L, 'Header', k.header ? printable(k.header) + (k.headerOffset > 0 ? ' (at offset ' + k.headerOffset + ')' : '') : '(missing)');
    kv(L, 'Size', fmtSize(b.length));
    section(L, 'Interpretation');
    const c = k.counts;
    const notes = [];
    if (c['/JS'].count + c['/JavaScript'].count) notes.push('JavaScript present');
    if (c['/OpenAction'].count + c['/AA'].count) notes.push('automatic action present');
    if ((c['/JS'].count + c['/JavaScript'].count) && (c['/OpenAction'].count + c['/AA'].count)) notes.push('automatic action combined with JavaScript: strongly suspicious');
    if (c['/Launch'].count) notes.push('launch action present');
    if (c['/EmbeddedFile'].count) notes.push('embedded file(s) present');
    if (c['/ObjStm'].count) notes.push('object streams present: keyword counts can miss names compressed inside them (use the full analysis)');
    if (c['/Encrypt'].count) notes.push('document is encrypted: names inside strings/streams may be hidden');
    if (c['/JBIG2Decode'].count) notes.push('JBIG2 codec present');
    if (c['/RichMedia'].count) notes.push('rich media present');
    if (c['/XFA'].count) notes.push('XFA form present');
    if (k.eofCount > 1) notes.push((k.eofCount - 1) + ' incremental update(s)');
    if (k.bytesAfterLastEof > 0) notes.push(k.bytesAfterLastEof + ' bytes after the last %%EOF');
    if (c.obj.count !== c.endobj.count) notes.push('obj/endobj counts differ (' + c.obj.count + ' vs ' + c.endobj.count + '): malformed or crafted structure');
    if (c.stream.count !== c.endstream.count) notes.push('stream/endstream counts differ (' + c.stream.count + ' vs ' + c.endstream.count + ')');
    if (!notes.length) notes.push('no risky keywords');
    for (const n of notes) L.push('  - ' + n);
    section(L, 'Keyword counts  (count(obfuscated with #xx escapes))');
    for (const name of PDF_KEYWORDS) { const c = k.counts[name]; L.push('  ' + name.padEnd(16) + String(c.count).padStart(6) + (c.obfuscated ? '(' + c.obfuscated + ')' : '')); }
    L.push('  ' + '%%EOF'.padEnd(16) + String(k.eofCount).padStart(6));
    L.push('  ' + 'After last %%EOF'.padEnd(16) + String(k.bytesAfterLastEof).padStart(6));
    const obf = Object.entries(k.allNames).filter(([, v]) => v.obfuscated);
    if (obf.length) {
      section(L, 'All names written with #xx escapes');
      for (const [n, v] of obf) L.push('  ' + n + '  x' + v.obfuscated + ' (of ' + v.count + ')');
    }
    return L.join('\n');
  });
}

function pushEncryption(L, enc) {
  section(L, 'Encryption');
  if (!enc) { L.push('  not encrypted'); return; }
  kv(L, '  Handler', enc.filter + (enc.subFilter ? ' / ' + enc.subFilter : ''));
  kv(L, '  V / R', enc.V + ' / ' + enc.R);
  kv(L, '  Key length', enc.lengthBits + ' bits');
  kv(L, '  Algorithm', enc.algorithm);
  if (enc.cryptFilters && Object.keys(enc.cryptFilters).length) kv(L, '  Crypt filters', Object.entries(enc.cryptFilters).map(([k, v]) => k + '=' + v.CFM).join(', '));
  kv(L, '  P', enc.P + ' (0x' + ((enc.P >>> 0).toString(16)) + ')');
  kv(L, '  Allowed', enc.permissions.join(', ') || '(nothing)');
  kv(L, '  Denied', enc.denied.join(', ') || '(nothing)');
  kv(L, '  Encrypt metadata', enc.encryptMetadata ? 'yes' : 'no');
  kv(L, '  Decryption', enc.decrypted ? 'OK with the empty user password' : 'not possible: ' + enc.reason);
}

export function pdfAnalyze(input) {
  return safeReport(() => {
    const r = inputBytes(input); if (r.error) return r.error;
    const b = r.bytes;
    if (notPdf(b)) return 'Error: input does not look like a PDF (no %PDF header and no indirect objects).';
    const a = analyzePdf(b);
    const L = [];
    title(L, 'PDF Analysis');
    kv(L, 'Version', a.version || '(no header)');
    kv(L, 'Size', fmtSize(b.length));
    const h = hashes(b);
    kv(L, 'MD5', h.md5); kv(L, 'SHA-256', h.sha256);
    kv(L, 'Objects', a.objectCount + ' (' + a.objStms.reduce((s, o) => s + o.objects.length, 0) + ' inside ' + a.objStms.length + ' object stream(s))');
    kv(L, 'Pages', a.pageCount + (a.pageObjects !== a.pageCount ? ' (catalog says ' + a.pageCount + ', ' + a.pageObjects + ' page objects found)' : ''));
    kv(L, 'Xref', a.xrefTables.length + ' table(s), ' + a.xrefStreams.length + ' stream(s), ' + a.trailers + ' trailer(s)');
    kv(L, '%%EOF markers', a.keywords.eofCount + ', ' + a.keywords.bytesAfterLastEof + ' bytes after the last');
    kv(L, 'Forms', a.forms.acroForm ? 'AcroForm (' + a.forms.fields + ' top-level fields)' + (a.forms.xfa ? ' + XFA' : '') : 'none');
    pushFindings(L, a.findings);
    pushEncryption(L, a.encryption);
    section(L, 'Document information');
    if (!Object.keys(a.info).length) L.push('  (no info dictionary)');
    for (const [k, v] of Object.entries(a.info)) L.push('  ' + (k + ':').padEnd(16) + ' ' + printable(v));
    if (a.xmp) {
      section(L, 'XMP metadata (object ' + a.xmp.object + ')');
      if (!Object.keys(a.xmp.fields).length) L.push('  (no recognised fields)');
      for (const [k, v] of Object.entries(a.xmp.fields)) L.push('  ' + (k + ':').padEnd(22) + ' ' + printable(v));
    }
    section(L, 'Actions (' + a.actions.length + ')');
    if (!a.actions.length) L.push('  (none)');
    for (const x of a.actions) L.push('  obj ' + x.object + '  ' + x.type.padEnd(12) + ' trigger: ' + x.trigger + (x.target ? '\n      target: ' + printable(x.target) : ''));
    if (a.uris.length) { section(L, 'URIs (' + a.uris.length + ')'); for (const u of a.uris) L.push('  ' + printable(u.uri)); }
    if (a.launches.length) {
      section(L, 'Launch commands');
      for (const l of a.launches) L.push('  obj ' + l.object + ': file=' + printable(l.file || '') + (l.params ? '  params=' + printable(l.params) : '') + (l.operation ? '  op=' + l.operation : '') + (l.directory ? '  dir=' + l.directory : ''));
    }
    section(L, 'JavaScript (' + a.javascript.length + ')');
    if (!a.javascript.length) L.push('  (none)');
    a.javascript.forEach((j, i) => { L.push('  #' + (i + 1) + ' object ' + j.object + ' via ' + j.source + ' (' + j.trigger + ')'); L.push(j.code); L.push(''); });
    section(L, 'Embedded files (' + a.embeddedFiles.length + ')');
    if (!a.embeddedFiles.length) L.push('  (none)');
    for (const e of a.embeddedFiles) pushEmbedded(L, e);
    if (a.superseded.length) {
      section(L, 'Content in superseded objects (' + a.superseded.length + ')');
      for (const sv of a.superseded) {
        L.push('  object ' + sv.object + ': ' + sv.reason);
        for (const c of sv.content) { L.push('    ' + c.kind + ': ' + printable(c.code == null ? c.detail : c.detail.split('\n')[0])); if (c.code != null) { L.push(c.code); L.push(''); } }
      }
    }
    if (a.streamErrors.length) { section(L, 'Stream decoding problems'); for (const s of a.streamErrors) L.push('  ' + s); }
    pushWarnings(L, a.warnings);
    return L.join('\n');
  });
}

function pushEmbedded(L, e) {
  L.push('  [' + e.index + '] ' + (e.name || '(unnamed)') + '  (stream object ' + e.object + ')');
  if (e.description) L.push('      description: ' + e.description);
  L.push('      size: ' + e.size + (e.declaredSize !== null ? ' (declared ' + e.declaredSize + ')' : '') + '   type: ' + e.magic.label + (e.subtype ? '   /Subtype ' + e.subtype : ''));
  L.push('      md5: ' + e.md5);
  L.push('      sha1: ' + e.sha1);
  L.push('      sha256: ' + e.sha256);
  if (e.filters.length) L.push('      filters: ' + e.filters.join(' > ') + (e.decodeError ? '  (' + e.decodeError + ')' : ''));
  if (e.nameFlags.length) L.push('      name flags: ' + e.nameFlags.join(', '));
}

export function pdfObjects(input, pdfObject) {
  return safeReport(() => {
    const r = inputBytes(input); if (r.error) return r.error;
    const b = r.bytes;
    if (notPdf(b)) return 'Error: input does not look like a PDF (no %PDF header and no indirect objects).';
    const model = parsePdf(b);
    const L = [];
    const want = String(pdfObject == null ? '' : pdfObject).trim();
    if (want) {
      const mm = /^(\d+)(?:\s+(\d+))?/.exec(want);
      if (!mm) return 'Error: object number must look like "12" or "12 0".';
      const key = mm[1] + ' ' + (mm[2] || '0');
      const rec = model.objects.get(key) || [...model.objects.values()].find((o) => String(o.n) === mm[1]);
      if (!rec) return 'Error: object ' + key + ' not found.';
      title(L, 'PDF Object ' + rec.n + ' ' + rec.g);
      kv(L, 'Location', rec.inObjStm ? 'inside object stream ' + rec.objStmKey : 'offset ' + rec.offset);
      section(L, 'Value');
      L.push(serialize(rec.value));
      if (rec.stream) {
        const st = model.getStream(rec);
        section(L, 'Stream (' + rec.stream.raw.length + ' raw bytes, ' + st.data.length + ' decoded bytes)');
        if (st.filters.length) L.push('filters: ' + st.filters.join(' > ') + '  applied: ' + (st.applied.join(' > ') || '(none)'));
        if (st.error) L.push('note: ' + st.error);
        L.push('');
        L.push(renderData(st.data));
      }
      return L.join('\n');
    }
    title(L, 'PDF Objects');
    kv(L, 'Version', model.version || '(no header)');
    kv(L, 'Objects', String(model.objects.size));
    kv(L, 'Trailer', serialize(model.trailer));
    if (model.decryptor) kv(L, 'Encryption', model.decryptor.ok ? 'decrypted with empty user password (' + model.decryptor.summary.algorithm + ')' : 'not decrypted: ' + model.decryptor.reason);
    section(L, 'Cross-reference');
    for (const x of model.xrefTables) L.push('  xref table at ' + x.offset + ': ' + x.entries + ' entries (' + x.inUse + ' in use, ' + x.free + ' free) in ' + x.subsections.length + ' subsection(s)');
    for (const x of model.xrefStreams) L.push('  xref stream ' + x.key + ': W=' + serialize(x.W) + ' Index=' + serialize(x.Index) + ' -> ' + x.entries + ' entries (' + x.inUse + ' in use, ' + x.compressed + ' compressed, ' + x.free + ' free)' + (x.error ? ' [' + x.error + ']' : ''));
    if (!model.xrefTables.length && !model.xrefStreams.length) L.push('  none found (object table rebuilt by scanning)');
    L.push('  startxref values: ' + (model.startxrefs.join(', ') || '(none)'));
    for (const o of model.objStms) L.push('  object stream ' + o.key + ': N=' + o.N + ' First=' + o.First + ', ' + o.decodedSize + ' decoded bytes, objects ' + o.objects.join(', ') + (o.error ? ' [' + o.error + ']' : ''));
    section(L, 'Objects');
    for (const key of model.order) {
      const rec = model.objects.get(key);
      const v = rec.value;
      let type = '';
      if (isDict(v)) { const t = model.resolve(v.d.Type), s = model.resolve(v.d.Subtype); type = [isName(t) ? '/' + t.v : '', isName(s) ? '/' + s.v : ''].filter(Boolean).join(' '); }
      const loc = rec.inObjStm ? 'in ObjStm ' + rec.objStmKey : '@' + rec.offset;
      let line = '  ' + (key + ' obj').padEnd(12) + ' ' + loc.padEnd(16) + ' ' + (type || (Array.isArray(v) ? 'array' : isDict(v) ? 'dict' : typeof v === 'number' ? 'number' : isStr(v) ? 'string' : isName(v) ? 'name' : 'other'));
      if (rec.stream) {
        const st = model.getStream(rec);
        line += '  stream ' + rec.stream.raw.length + ' -> ' + st.data.length + ' bytes' + (st.filters.length ? ' [' + st.filters.join(' > ') + ']' : '') + (st.error ? ' (' + st.error + ')' : '');
      }
      L.push(line);
      L.push('      ' + serialize(v));
    }
    pushWarnings(L, model.warnings);
    return L.join('\n');
  });
}

function renderData(d) {
  let printableCount = 0;
  for (let i = 0; i < d.length; i++) { const c = d[i]; if (c === 9 || c === 10 || c === 13 || (c >= 32 && c < 127)) printableCount++; }
  if (d.length === 0) return '(empty)';
  if (printableCount / d.length > 0.85) return latin1(d);
  return hexdump(d);
}

export function pdfJavascript(input) {
  return safeReport(() => {
    const r = inputBytes(input); if (r.error) return r.error;
    if (notPdf(r.bytes)) return 'Error: input does not look like a PDF (no %PDF header and no indirect objects).';
    const a = analyzePdf(r.bytes);
    const L = [];
    title(L, 'PDF JavaScript');
    if (a.encryption && !a.encryption.decrypted) L.push('Note: document is encrypted and could not be decrypted: ' + a.encryption.reason);
    if (!a.javascript.length) { L.push('No JavaScript found.'); return L.join('\n'); }
    a.javascript.forEach((j, i) => {
      section(L, '#' + (i + 1) + '  object ' + j.object + '  source: ' + j.source + '  trigger: ' + j.trigger + '  (' + j.code.length + ' chars)');
      if (j.error) L.push('[stream note: ' + j.error + ']');
      L.push(j.code);
    });
    return L.join('\n');
  });
}

export function pdfEmbeddedFiles(input, pdfEmbeddedEntry) {
  return safeReport(() => {
    const r = inputBytes(input); if (r.error) return r.error;
    if (notPdf(r.bytes)) return 'Error: input does not look like a PDF (no %PDF header and no indirect objects).';
    const a = analyzePdf(r.bytes);
    const want = String(pdfEmbeddedEntry == null ? '' : pdfEmbeddedEntry).trim();
    if (want) {
      const e = /^\d+$/.test(want) ? a.embeddedFiles.find((x) => x.index === +want) : a.embeddedFiles.find((x) => x.name === want) || a.embeddedFiles.find((x) => x.name.toLowerCase() === want.toLowerCase());
      if (!e) return 'Error: embedded file "' + want + '" not found. Available: ' + (a.embeddedFiles.map((x) => x.index + '=' + (x.name || 'object ' + x.object)).join(', ') || '(none)');
      return toDataUrl(e.data, e.magic.mime);
    }
    const L = [];
    title(L, 'PDF Embedded Files');
    if (!a.embeddedFiles.length) { L.push('No embedded files found.'); return L.join('\n'); }
    for (const e of a.embeddedFiles) pushEmbedded(L, e);
    L.push('');
    L.push('Set the entry parameter to an index or file name to retrieve the payload as a data URL.');
    return L.join('\n');
  });
}

export const OPS = guardOps([
  { id: 'pdf_triage', name: 'PDF Keyword Triage', category: 'document_analysis', func: pdfTriage, params: [] },
  { id: 'pdf_objects', name: 'PDF Objects', category: 'document_analysis', func: pdfObjects, params: ['pdfObject'] },
  { id: 'pdf_javascript', name: 'PDF JavaScript', category: 'document_analysis', func: pdfJavascript, params: [] },
  { id: 'pdf_embedded_files', name: 'PDF Embedded Files', category: 'document_analysis', func: pdfEmbeddedFiles, params: ['pdfEmbeddedEntry'] },
  { id: 'pdf_analyze', name: 'PDF Analyze', category: 'document_analysis', func: pdfAnalyze, params: [] },
]);

export const PARAMS = {
  pdfObject: { type: 'string', label: 'Object', description: 'Object number (e.g. "12" or "12 0") to dump with its decoded stream; empty lists every object', default: '' },
  pdfEmbeddedEntry: { type: 'string', label: 'Entry', description: 'Index or file name of the embedded file to return as a data URL; empty lists all embedded files', default: '' },
};
