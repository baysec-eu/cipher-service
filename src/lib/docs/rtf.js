/**
 * RTF triage: tolerant tokenizer modelled on how Word itself parses malformed RTF.
 *
 * analyzeRtf(bytes) -> {
 *   header, objects: [{ index, start, end, hexLength, rawSize, raw, ole1: {...}, package?: {...}, cfb?: {clsid, clsidName},
 *     objClass, objFlags[], monikers[], hashes, magic, obfuscation: { bin, quoteSymbols, controlWords, groups } }],
 *   template, fields[], indicators[], findings[], warnings[]
 * }
 *
 * Hex in \objdata is decoded after dropping whitespace and any non-hex character; \bin data inside
 * \objdata is added as raw bytes; the \'hh quirk (Word drops the last hex digit read so far when the
 * count is odd) is emulated, matching the behaviour exploited by obfuscated samples.
 */

import { parseOle1Object, parseOle10Native, findMonikers } from './oleObjects.js';
import { parseCFB, isCFB } from './cfb.js';
import { latin1, hashes, sniffMagic } from './officeUtils.js';
import { fieldSeverity } from './ooxml.js';
import { isWhitespaceCode, trimEndChars, trimEndNul } from '../util/trimEnd.js';

// Destination control words (RTF 1.9.1 list; \rtf, \private and \pxe deliberately excluded).
const DESTINATIONS = new Set(('aftncn aftnsep aftnsepc annotation atnauthor atndate atnid atnparent atnref atrfend atrfstart author background bkmkend bkmkstart blipuid buptim category colorschememapping colortbl comment company creatim datafield datastore defchp defpap do doccomm docvar dptxbxtext ebcend ebcstart factoidname falt fchars ffdeftext ffentrymcr ffexitmcr ffformat ffhelptext ffl ffname ffstattext field file filetbl fldinst fldrslt fldtype fontemb fonttbl footer footerf footerl footerr footnote formfield ftncn ftnsep ftnsepc g generator gridtbl header headerf headerl headerr hl hlfr hlinkbase hlloc hlsrc hsv info keywords latentstyles lchars levelnumbers leveltext lfolevel linkval list listlevel listname listoverride listoverridetable listpicture liststylename listtable listtext lsdlockedexcept macc maccPr mailmerge malnScr manager margPr mbar mbarPr mbaseJc mbegChr mborderBox mborderBoxPr mbox mboxPr mchr mcount mctrlPr md mdeg mdegHide mden mdiff mdPr me mendChr meqArr meqArrPr mf mfName mfPr mfunc mfuncPr mgroupChr mgroupChrPr mgrow mhideBot mhideLeft mhideRight mhideTop mlim mlimLoc mlimLow mlimLowPr mlimUpp mlimUppPr mm mmaddfieldname mmathPict mmaxDist mmc mmcJc mmconnectstr mmconnectstrdata mmcPr mmcs mmdatasource mmheadersource mmmailsubject mmodso mmodsofilter mmodsofldmpdata mmodsomappedname mmodsoname mmodsorecipdata mmodsosort mmodsosrc mmodsotable mmodsoudl mmodsoudldata mmodsouniquetag mmPr mmquery mmr mnary mnaryPr mnoBreak mnum mobjDist moMath moMathPara moMathParaPr mopEmu mphant mphantPr mplcHide mpos mr mrad mradPr mrPr msepChr mshow mshp msPre msPrePr msSub msSubPr msSubSup msSubSupPr msSup msSupPr mstrikeBLTR mstrikeH mstrikeTLBR mstrikeV msub msubHide msup msupHide mtransp mtype mvertJc mvfmf mvfml mvtof mvtol mzeroAsc mzeroDesc mzeroWid nesttableprops nonesttables objalias objclass objdata object objname objsect oldcprops oldpprops oldsprops oldtprops oleclsid operator panose password passwordhash pgp pgptbl picprop pict pn pnseclvl pntext pntxta pntxtb printim propname protend protstart protusertbl result revtbl revtim rxe shp shpgrp shpinst shppict shprslt shptxt sn sp staticval stylesheet subject sv svb tc template themedata title txe ud upr userprops wgrffmtfilter windowcaption writereservation writereservhash xe xform xmlattrname xmlattrvalue xmlclose xmlname xmlnstbl xmlopen margSz pnaiu pnaiud').split(' '));

const isLetter = (c) => (c >= 65 && c <= 90) || (c >= 97 && c <= 122);
const isDigit = (c) => c >= 48 && c <= 57;
const isHex = (c) => isDigit(c) || (c >= 65 && c <= 70) || (c >= 97 && c <= 102);

const OBJ_FLAG_WORDS = new Set(['objemb', 'objlink', 'objautlink', 'objsub', 'objpub', 'objicemb', 'objhtml', 'objocx', 'objupdate', 'objsetsize', 'objlock']);

function hexToBytesLoose(digits) {
  const n = digits.length >> 1;
  const out = new Uint8Array(n);
  for (let i = 0; i < n; i++) {
    const a = digits[2 * i], b = digits[2 * i + 1];
    const v = (c) => (c <= 57 ? c - 48 : (c | 0x20) - 87);
    out[i] = (v(a) << 4) | v(b);
  }
  return out;
}

export function isRtf(b) {
  return b && b.length >= 4 && b[0] === 0x7B && b[1] === 0x5C && b[2] === 0x72 && b[3] === 0x74; // "{\rt"
}

export function analyzeRtf(bytes) {
  const warnings = [];
  const res = { objects: [], fields: [], indicators: [], findings: [], warnings, template: null, controlWordCounts: {} };
  const b = bytes;
  const size = b.length;
  res.header = latin1(b, 0, Math.min(size, 16));
  if (!isRtf(b)) warnings.push('Input does not start with "{\\rt"; parsing anyway.');
  else if (!/^\{\\rtf1/.test(res.header)) res.indicators.push({ severity: 'medium', title: 'Non-standard RTF header', detail: `Header is ${JSON.stringify(res.header.slice(0, 8))}; Word accepts "{\\rt" alone, so a mangled header is a known evasion of file-type checks.` });

  // destination stack
  const docDest = { cword: null, level: 0, data: [], start: 0 };
  let dests = [docDest];
  let cur = docDest;
  let level = 0;
  let objCtx = null; // current \object group context
  const objGroups = [];
  const textOf = (d) => latin1(Uint8Array.from(d.data));

  const closeDest = (endIndex) => {
    const d = cur;
    d.end = endIndex;
    onClose(d);
    if (dests.length > 1) dests.pop();
    cur = dests[dests.length - 1];
  };
  const openDest = (cword, startIndex) => {
    if (cur.level === level && cur !== docDest) closeDest(startIndex);
    const d = { cword, level, data: [], start: startIndex, bin: 0, quote: 0, cwords: 0, groups: 0 };
    dests.push(d);
    cur = d;
    if (cword === 'object') { objCtx = { level, flags: [], objClass: null, start: startIndex, datas: [] }; objGroups.push(objCtx); }
  };
  const onClose = (d) => {
    if (d.cword === 'objdata') {
      // keep hex digits only (whitespace and junk are ignored by Word)
      let digits = d.data.filter(isHex);
      if (digits.length & 1) digits = digits.slice(0, -1);
      const raw = hexToBytesLoose(digits);
      const obj = describeObject(raw, d, res.objects.length);
      obj.hexDigits = digits.length;
      obj.nonHexDropped = d.data.filter((c) => !isHex(c) && c !== 32 && c !== 9 && c !== 10 && c !== 13 && c !== 12 && c !== 11).length;
      if (objCtx) { obj.objClass = objCtx.objClass; obj.objFlags = objCtx.flags.slice(); objCtx.datas.push(obj); }
      res.objects.push(obj);
    } else if (d.cword === 'objclass' && objCtx) {
      objCtx.objClass = trimEndChars(textOf(d), (c) => c === 59 || isWhitespaceCode(c)).trim();
    } else if (d.cword === 'template') {
      res.template = textOf(d).trim();
    } else if (d.cword === 'fldinst') {
      const t = textOf(d).replace(/\s+/g, ' ').trim();
      if (t) res.fields.push({ instruction: t, kind: (/^\s*([A-Za-z]+)/.exec(t) || [, ''])[1].toUpperCase(), severity: fieldSeverity(t) });
    } else if (d.cword === 'object') {
      if (objCtx && objCtx.level === d.level) objCtx = null;
    }
  };

  let i = 0;
  let guard = 0;
  const listOverrideCounts = [];
  while (i < size) {
    if (++guard > size * 4 + 1000) { warnings.push('Tokenizer did not advance; stopped.'); break; }
    const c = b[i];
    if (c === 0x7B) { // {
      level++;
      if (cur.cword === 'objdata') cur.groups++;
      i++; continue;
    }
    if (c === 0x7D) { // }
      if (level === cur.level && cur !== docDest) closeDest(i);
      if (level > 0) level--;
      else res.unbalanced = (res.unbalanced || 0) + 1;
      i++; continue;
    }
    if (c === 0x5C) { // backslash
      if (i + 1 < size && isLetter(b[i + 1])) {
        let j = i + 1;
        while (j < size && j - i - 1 < 250 && isLetter(b[j])) j++;
        const name = latin1(b, i + 1, j);
        let param = null;
        let k = j;
        if (k < size && (b[k] === 0x2D || isDigit(b[k]))) {
          let m = k + (b[k] === 0x2D ? 1 : 0);
          const ds = m;
          while (m < size && isDigit(b[m])) m++;
          if (m > ds) { param = latin1(b, k, m); k = m; }
        }
        const startAfter = k;
        res.controlWordCounts[name] = (res.controlWordCounts[name] || 0) + 1;
        if (DESTINATIONS.has(name)) openDest(name, startAfter);
        else if (cur.cword === 'objdata') cur.cwords++;
        if (OBJ_FLAG_WORDS.has(name) && objCtx) objCtx.flags.push(name);
        if (name === 'listoverridecount' && param != null) listOverrideCounts.push(+param);
        i = startAfter;
        if (name === 'bin') {
          let binlen = param == null ? 0 : parseInt(param, 10);
          if (!(binlen > 0)) binlen = 0;
          if (i < size && b[i] === 0x20) i++;
          const end = Math.min(size, i + binlen);
          if (i + binlen > size) warnings.push(`\\bin length ${binlen} at ${startAfter} runs past the end of the file.`);
          if (cur.cword === 'objdata') {
            cur.bin++;
            const hx = '0123456789abcdef';
            for (let q = i; q < end; q++) { cur.data.push(hx.charCodeAt(b[q] >> 4), hx.charCodeAt(b[q] & 15)); }
          }
          i = end;
        }
        continue;
      }
      if (i + 1 < size) {
        const sym = b[i + 1];
        i += 2;
        const textDest = cur.cword === 'objclass' || cur.cword === 'template' || cur.cword === 'fldinst';
        if (textDest && cur.data.length < 1e6) {
          if (sym === 0x5C || sym === 0x7B || sym === 0x7D) cur.data.push(sym);
          else if (sym === 0x7E) cur.data.push(0x20);
          else if (sym === 0x27 && i + 2 <= size && isHex(b[i]) && isHex(b[i + 1])) cur.data.push(parseInt(latin1(b, i, i + 2), 16));
        }
        if (sym === 0x27) { // \'hh
          i += 2;
          if (cur.cword === 'objdata') {
            cur.quote++;
            // compact to hex digits only (incrementally: data before cur.clean is already clean)
            let w = cur.clean || 0;
            for (let r = w; r < cur.data.length; r++) if (isHex(cur.data[r])) cur.data[w++] = cur.data[r];
            cur.data.length = w;
            if (w & 1) { cur.data.pop(); w--; }
            cur.clean = w;
          }
        }
        continue;
      }
      i++; continue;
    }
    // plain text run
    let j = i;
    while (j < size && b[j] !== 0x7B && b[j] !== 0x7D && b[j] !== 0x5C) j++;
    if (cur.cword === 'objdata') { for (let q = i; q < j; q++) cur.data.push(b[q]); }
    else if (cur.cword === 'objclass' || cur.cword === 'template' || cur.cword === 'fldinst') { for (let q = i; q < j && cur.data.length < 1e6; q++) if (b[q] !== 0x0D && b[q] !== 0x0A) cur.data.push(b[q]); }
    i = j;
  }
  // end of file: close all groups
  while (level > 0) { if (level === cur.level && cur !== docDest) closeDest(size); level--; }
  if (res.unbalanced) res.indicators.push({ severity: 'low', title: 'Unbalanced closing braces', detail: `${res.unbalanced} extra "}" encountered.` });

  // ---- indicators
  const anomalousLists = listOverrideCounts.filter((n) => ![0, 1, 9].includes(n));
  if (anomalousLists.length) res.indicators.push({ severity: 'high', title: 'Anomalous \\listoverridecount values', detail: `Values ${[...new Set(anomalousLists)].join(', ')} (valid values are 0, 1 or 9); matches the list-override memory corruption exploit class.` });
  for (const o of res.objects) {
    const cls = `${o.objClass || ''} ${o.ole1 && o.ole1.className ? o.ole1.className : ''}`.toLowerCase();
    if (/equation/.test(cls) || (o.cfb && /^0002CE0[23]-|^00021700-|^0003000B-|^0004A6B0-/.test(o.cfb.clsid || ''))) {
      res.indicators.push({ severity: 'high', title: `Object #${o.index}: Equation Editor object`, detail: 'Equation Editor (EQNEDT32) objects are the vehicle of a well-known memory corruption exploit class (2017-2018). Indicator only, not a verdict.' });
    }
    if (/ole2link/.test(cls) || (o.cfb && o.cfb.clsid === '00000300-0000-0000-C000-000000000046')) {
      res.indicators.push({ severity: o.monikers.some((m) => m.type === 'URL moniker') ? 'critical' : 'high', title: `Object #${o.index}: OLE2Link object`, detail: 'Linked OLE object' + (o.monikers.length ? ' with ' + o.monikers.map((m) => m.type + (m.url ? ' ' + m.url : m.path ? ' ' + m.path : '')).join(', ') : '') + ' (remote HTA / script moniker exploit class).' });
    } else if (o.monikers.some((m) => m.type === 'URL moniker')) {
      res.indicators.push({ severity: 'high', title: `Object #${o.index}: URL moniker`, detail: o.monikers.filter((m) => m.url).map((m) => m.url).join(', ') });
    }
    if (/mscomctl|listview|treeview|toolbar|tabstrip|imagecombo/i.test(cls)) res.indicators.push({ severity: 'high', title: `Object #${o.index}: legacy common-controls ActiveX class`, detail: `${o.objClass || o.ole1?.className} (associated with older ActiveX exploit classes).` });
    if (/htmlfile|scriptlet|scrobj/i.test(cls)) res.indicators.push({ severity: 'high', title: `Object #${o.index}: script-capable class`, detail: o.objClass || o.ole1?.className });
    if (o.objFlags && o.objFlags.includes('objupdate')) res.indicators.push({ severity: 'medium', title: `Object #${o.index}: \\objupdate`, detail: 'Forces the object to update (load) when the document opens.' });
    if (o.objFlags && (o.objFlags.includes('objautlink') || o.objFlags.includes('objlink'))) res.indicators.push({ severity: 'medium', title: `Object #${o.index}: linked object`, detail: o.objFlags.join(', ') });
    if (o.obfuscation.bin || o.obfuscation.quoteSymbols || o.obfuscation.controlWords || o.obfuscation.groups || o.nonHexDropped) {
      res.indicators.push({ severity: 'medium', title: `Object #${o.index}: obfuscated object data`, detail: `\\bin blocks ${o.obfuscation.bin}, \\' symbols ${o.obfuscation.quoteSymbols}, control words ${o.obfuscation.controlWords}, nested groups ${o.obfuscation.groups}, junk characters dropped ${o.nonHexDropped}` });
    }
  }
  if (res.template) {
    const remote = /^(https?|ftp):|^\\\\|^file:/i.test(res.template);
    res.indicators.push({ severity: remote ? 'high' : 'low', title: remote ? 'Remote template (\\*\\template)' : 'Template reference', detail: res.template });
  }
  for (const f of res.fields) if (f.severity !== 'info') res.indicators.push({ severity: f.severity, title: `Field ${f.kind}`, detail: f.instruction });
  if (objGroups.length && !res.objects.length) res.indicators.push({ severity: 'low', title: '\\object group without \\objdata', detail: `${objGroups.length} object group(s) carry no data.` });
  // findings
  for (const o of res.objects) {
    const sev = o.package && o.package.magic && /executable|shortcut|script/i.test(o.package.magic) ? 'critical'
      : o.package ? 'high' : 'medium';
    res.findings.push({ severity: sev, title: `Embedded object #${o.index}${o.ole1 && o.ole1.className ? ' (' + o.ole1.className + ')' : ''}`, detail: o.package ? `OLE Package "${o.package.fileName}" ${o.package.payloadSize} bytes, ${o.package.magic}, MD5 ${o.package.hashes.md5}` : `${o.rawSize} bytes, ${o.magic}${o.cfb ? ', CFB CLSID ' + o.cfb.clsid + (o.cfb.clsidName ? ' (' + o.cfb.clsidName + ')' : '') : ''}` });
  }
  res.findings.push(...res.indicators);
  return res;
}

function describeObject(raw, d, index) {
  const o = { index, start: d.start, end: d.end, rawSize: raw.length, raw, hashes: hashes(raw), magic: sniffMagic(raw), monikers: [], obfuscation: { bin: d.bin, quoteSymbols: d.quote, controlWords: d.cwords, groups: d.groups } };
  const ole1 = parseOle1Object(raw);
  if (ole1.formatId === 1 || ole1.formatId === 2) {
    o.ole1 = { className: ole1.className, topic: ole1.topic, item: ole1.item, kind: ole1.kind, formatId: ole1.formatId, dataSize: ole1.dataSize, warnings: ole1.warnings };
    const data = ole1.data || new Uint8Array(0);
    o.oleData = data;
    o.oleDataHashes = hashes(data);
    o.oleDataMagic = sniffMagic(data);
    if (trimEndNul(ole1.className.toLowerCase()) === 'package') {
      const p = parseOle10Native(data, { hasSizeHeader: false });
      o.package = { fileName: p.fileName, sourcePath: p.sourcePath, tempPath: p.tempPath, payloadSize: p.payload ? p.payload.length : 0, payload: p.payload, hashes: p.hashes || hashes(new Uint8Array(0)), magic: p.magic || 'empty', warnings: p.warnings };
    } else if (isCFB(data)) {
      const c = parseCFB(data);
      if (c.ok) o.cfb = { clsid: c.root.clsid, clsidName: c.root.clsidName, streams: c.streams.map((s) => s.path) };
    }
    o.monikers = findMonikers(data);
  } else {
    o.notOle1 = true;
    o.monikers = findMonikers(raw);
  }
  return o;
}
