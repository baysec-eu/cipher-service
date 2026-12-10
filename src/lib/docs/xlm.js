/**
 * Excel 4.0 (XLM) macro sheet analysis.
 *
 * parseBiffWorkbook(bytes)  BIFF5/BIFF8 "Workbook"/"Book" stream ->
 *   { biff, sheets: [{ name, type, visibility, offset }], definedNames: [{ name, builtin, hidden, formula, autoExec }],
 *     formulas: [{ sheet, cell, formula, value?, functions[], strings[] }], encrypted, warnings[] }
 * parseXlsxMacrosheets(entries) OOXML (.xlsm/.xlsx/.xltm) -> same shape, from workbook.xml + xl/macrosheets/*.xml
 * parseXlsbWorkbook(entries)    XLSB (BIFF12) -> same shape
 * decodeFormula(rgce, ctx)      tokens (BIFF8 or BIFF12 layout) -> { text, functions[], strings[], complete }
 */

import { XLM_FUNCTIONS } from './xlmFunctions.js';
import { u16, u32, latin1, utf16le, utf8, xmlFindTags, xmlUnescape, xmlAttrs } from './officeUtils.js';

const BUILTIN_NAMES = ['Consolidate_Area', 'Auto_Open', 'Auto_Close', 'Extract', 'Database', 'Criteria', 'Print_Area', 'Print_Titles', 'Recorder', 'Data_Form', 'Auto_Activate', 'Auto_Deactivate', 'Sheet_Title', '_FilterDatabase'];
export const AUTOEXEC_NAME_RE = /^(_xlnm\.)?(auto_open|auto_close|auto_activate|auto_deactivate)\d*$/i;
const SHEET_TYPES = { 0x00: 'worksheet', 0x01: 'Excel 4.0 macro sheet', 0x02: 'chart', 0x06: 'VBA module' };
const VISIBILITY = { 0: 'visible', 1: 'hidden', 2: 'very hidden' };
export const DANGEROUS_XLM = ['EXEC', 'CALL', 'REGISTER', 'REGISTER.ID', 'FORMULA', 'FORMULA.FILL', 'FORMULA.ARRAY', 'RUN', 'FOPEN', 'FWRITE', 'FWRITELN', 'FCLOSE', 'URLDOWNLOADTOFILE', 'GET.WORKSPACE', 'GET.CELL', 'SET.VALUE', 'SET.NAME', 'CHAR', 'HALT', 'GOTO', 'WHILE', 'NEXT', 'FILE.DELETE', 'FILES', 'APP.MAXIMIZE', 'ALERT', 'SAVE.AS', 'CREATE.OBJECT', 'EVALUATE', 'MID', 'WORKBOOK.HIDE', 'ON.TIME', 'DIRECTORY'];
const HIGH_RISK_XLM = new Set(['EXEC', 'CALL', 'REGISTER', 'REGISTER.ID', 'URLDOWNLOADTOFILE', 'FOPEN', 'FWRITE', 'FWRITELN', 'FILE.DELETE', 'CREATE.OBJECT', 'SAVE.AS']);

export function isHighRiskXlm(fn) { return HIGH_RISK_XLM.has(String(fn).toUpperCase()); }

function colName(c) {
  let s = '';
  c += 1;
  while (c > 0) { const m = (c - 1) % 26; s = String.fromCharCode(65 + m) + s; c = Math.floor((c - 1) / 26); }
  return s;
}
export function cellName(row, col) { return colName(col) + (row + 1); }

function readF64(b, o) {
  if (o + 8 > b.length) return NaN;
  return new DataView(b.buffer, b.byteOffset + o, 8).getFloat64(0, true);
}

function fmtNum(v) {
  if (!isFinite(v)) return String(v);
  return Number.isInteger(v) ? String(v) : String(+v.toPrecision(15));
}

function fnName(id) {
  const f = XLM_FUNCTIONS[id];
  if (f) return f[0];
  if (id & 0x8000) { const g = XLM_FUNCTIONS[id & 0x7FFF]; if (g) return g[0]; }
  return `FUNC_0x${id.toString(16)}`;
}
function fnArity(id) { const f = XLM_FUNCTIONS[id]; return f && f[1] != null ? f[1] : null; }

/**
 * Decode a parsed formula (rgce). ctx: { biff12, names: [], sheets: [], externNames? }
 * Best effort: renders infix text from the RPN stack; on an unknown token stops and
 * marks the formula incomplete but keeps the evidence collected so far.
 */
export function decodeFormula(rgce, ctx = {}) {
  const b12 = !!ctx.biff12;
  const stack = [];
  const functions = [];
  const strings = [];
  let p = 0;
  let complete = true;
  let note = '';
  const ref = (rw, col) => {
    const colRel = col & 0x4000, rowRel = col & 0x8000;
    const c = col & 0x3FFF;
    return (colRel ? '' : '$') + colName(c) + (rowRel ? '' : '$') + (rw + 1);
  };
  const binop = (op) => { const r = stack.pop() ?? '?'; const l = stack.pop() ?? '?'; stack.push(l + op + r); };
  const sheetOf = (ixti) => (ctx.sheets && ctx.sheets[ixti] != null ? ctx.sheets[ixti] : (ctx.externSheets && ctx.externSheets[ixti]) || `sheet#${ixti}`);
  let guard = 0;
  while (p < rgce.length) {
    if (++guard > 100000) { complete = false; note = 'token limit'; break; }
    const ptg = rgce[p++];
    const base = ptg & 0x1F; // class bits stripped for operand tokens 0x20-0x7F
    if (ptg < 0x20) {
      switch (ptg) {
        case 0x01: p += b12 ? 4 : 4; stack.push('(shared/array formula)'); break; // tExp
        case 0x02: p += b12 ? 4 : 4; stack.push('(table)'); break; // tTbl
        case 0x03: binop('+'); break; case 0x04: binop('-'); break; case 0x05: binop('*'); break;
        case 0x06: binop('/'); break; case 0x07: binop('^'); break; case 0x08: binop('&'); break;
        case 0x09: binop('<'); break; case 0x0A: binop('<='); break; case 0x0B: binop('='); break;
        case 0x0C: binop('>='); break; case 0x0D: binop('>'); break; case 0x0E: binop('<>'); break;
        case 0x0F: binop(' '); break; case 0x10: binop(','); break; case 0x11: binop(':'); break;
        case 0x12: stack.push('+' + (stack.pop() ?? '')); break;
        case 0x13: stack.push('-' + (stack.pop() ?? '')); break;
        case 0x14: stack.push((stack.pop() ?? '') + '%'); break;
        case 0x15: stack.push('(' + (stack.pop() ?? '') + ')'); break;
        case 0x16: stack.push(''); break;
        case 0x17: { // tStr
          let s = '';
          if (b12) {
            const n = u16(rgce, p); p += 2;
            s = utf16le(rgce, p, p + n * 2); p += n * 2;
          } else if (ctx.biff5) {
            const n = rgce[p++]; s = latin1(rgce, p, p + n); p += n;
          } else {
            const n = rgce[p++]; const hi = rgce[p++] & 1;
            if (hi) { s = utf16le(rgce, p, p + n * 2); p += n * 2; } else { s = latin1(rgce, p, p + n); p += n; }
          }
          strings.push(s);
          stack.push('"' + s.replace(/"/g, '""') + '"');
          break;
        }
        case 0x18: { // extended (BIFF8 tElfLel etc.) - not used in macro sheets
          complete = false; note = 'extended ptg 0x18'; p = rgce.length; break;
        }
        case 0x19: { // tAttr
          const grbit = rgce[p];
          const w = u16(rgce, p + 1);
          p += 3;
          if (grbit & 0x04) p += (w + 1) * 2; // tAttrChoose jump table
          if (grbit & 0x10) { stack.push('SUM(' + (stack.pop() ?? '') + ')'); functions.push('SUM'); } // tAttrSum
          break;
        }
        case 0x1C: stack.push('#ERR' + rgce[p] ); p += 1; break;
        case 0x1D: stack.push(rgce[p] ? 'TRUE' : 'FALSE'); p += 1; break;
        case 0x1E: stack.push(String(u16(rgce, p))); p += 2; break;
        case 0x1F: stack.push(fmtNum(readF64(rgce, p))); p += 8; break;
        default: complete = false; note = `unknown token 0x${ptg.toString(16)}`; p = rgce.length;
      }
      continue;
    }
    switch (base) {
      case 0x00: { // tArray (0x20/0x40/0x60)
        p += b12 ? 14 : 7; stack.push('{array}'); break;
      }
      case 0x01: { // tFunc
        const id = u16(rgce, p); p += 2;
        const name = fnName(id);
        functions.push(name);
        let n = fnArity(id);
        if (n == null) n = 1;
        const args = [];
        for (let i = 0; i < n; i++) args.unshift(stack.pop() ?? '');
        stack.push(name + '(' + args.join(',') + ')');
        break;
      }
      case 0x02: { // tFuncVar
        const n = rgce[p] & 0x7F; const id = u16(rgce, p + 1); p += 3;
        const name = fnName(id);
        functions.push(name);
        const args = [];
        for (let i = 0; i < n; i++) args.unshift(stack.pop() ?? '');
        let fname = name;
        if (id === 0x00FF && args.length) fname = String(args.shift()).replace(/^"|"$/g, ''); // user-defined: first arg is the name
        stack.push(fname + '(' + args.join(',') + ')');
        break;
      }
      case 0x03: { // tName
        const idx = b12 ? u32(rgce, p) : u16(rgce, p); p += b12 ? 4 : ctx.biff5 ? 14 : 4;
        stack.push((ctx.names && ctx.names[idx - 1] && ctx.names[idx - 1].name) || `name#${idx}`);
        break;
      }
      case 0x04: { // tRef
        if (b12) { const rw = u32(rgce, p), col = u16(rgce, p + 4); p += 6; stack.push(ref(rw, col)); }
        else if (ctx.biff5) { const rw = u16(rgce, p), col = rgce[p + 2]; p += 3; stack.push(ref(rw & 0x3FFF, col | (rw & 0xC000))); }
        else { const rw = u16(rgce, p), col = u16(rgce, p + 2); p += 4; stack.push(ref(rw, col)); }
        break;
      }
      case 0x05: { // tArea
        if (b12) { const r1 = u32(rgce, p), r2 = u32(rgce, p + 4), c1 = u16(rgce, p + 8), c2 = u16(rgce, p + 10); p += 12; stack.push(ref(r1, c1) + ':' + ref(r2, c2)); }
        else if (ctx.biff5) { const r1 = u16(rgce, p), r2 = u16(rgce, p + 2), c1 = rgce[p + 4], c2 = rgce[p + 5]; p += 6; stack.push(ref(r1 & 0x3FFF, c1 | (r1 & 0xC000)) + ':' + ref(r2 & 0x3FFF, c2 | (r2 & 0xC000))); }
        else { const r1 = u16(rgce, p), r2 = u16(rgce, p + 2), c1 = u16(rgce, p + 4), c2 = u16(rgce, p + 6); p += 8; stack.push(ref(r1, c1) + ':' + ref(r2, c2)); }
        break;
      }
      case 0x06: p += b12 ? 6 : 6; break; // tMemArea: reserved + cce; subexpression follows
      case 0x07: p += b12 ? 6 : 6; break; // tMemErr
      case 0x08: p += b12 ? 6 : 6; break; // tMemNoMem
      case 0x09: p += 2; break; // tMemFunc
      case 0x0A: p += b12 ? 6 : ctx.biff5 ? 3 : 4; stack.push('#REF!'); break; // tRefErr
      case 0x0B: p += b12 ? 12 : ctx.biff5 ? 6 : 8; stack.push('#REF!'); break; // tAreaErr
      case 0x0C: { // tRefN
        if (b12) { const rw = u32(rgce, p) | 0, col = u16(rgce, p + 4); p += 6; stack.push(`R[${rw}]C[${(col << 18) >> 18}]`); }
        else if (ctx.biff5) { p += 3; stack.push('(relative ref)'); }
        else { const rw = (u16(rgce, p) << 16) >> 16, col = u16(rgce, p + 2); p += 4; stack.push(`R[${rw}]C[${((col & 0xFF) << 24) >> 24}]`); }
        break;
      }
      case 0x0D: p += b12 ? 12 : ctx.biff5 ? 6 : 8; stack.push('(relative area)'); break; // tAreaN
      case 0x19: { // tNameX
        if (ctx.biff5) { p += 24; stack.push('(external name)'); break; }
        const ixti = u16(rgce, p); const idx = b12 ? u32(rgce, p + 2) : u16(rgce, p + 2); p += b12 ? 6 : 6;
        stack.push((ctx.externNames && ctx.externNames[idx - 1]) || `[${ixti}]name#${idx}`);
        break;
      }
      case 0x1A: { // tRef3d
        if (ctx.biff5) { const it = (u16(rgce, p + 10) << 16) >> 16; const rw = u16(rgce, p + 14), col = rgce[p + 16]; p += 17; stack.push((it >= 0 && ctx.sheets && ctx.sheets[it] != null ? ctx.sheets[it] : 'extern') + '!' + ref(rw & 0x3FFF, col | (rw & 0xC000))); break; }
        const ixti = u16(rgce, p);
        if (b12) { const rw = u32(rgce, p + 2), col = u16(rgce, p + 6); p += 8; stack.push(sheetOf(ixti) + '!' + ref(rw, col)); }
        else { const rw = u16(rgce, p + 2), col = u16(rgce, p + 4); p += 6; stack.push(sheetOf(ixti) + '!' + ref(rw, col)); }
        break;
      }
      case 0x1B: { // tArea3d
        if (ctx.biff5) { p += 20; stack.push('(3D area)'); break; }
        const ixti = u16(rgce, p);
        if (b12) { const r1 = u32(rgce, p + 2), r2 = u32(rgce, p + 6), c1 = u16(rgce, p + 10), c2 = u16(rgce, p + 12); p += 14; stack.push(sheetOf(ixti) + '!' + ref(r1, c1) + ':' + ref(r2, c2)); }
        else { const r1 = u16(rgce, p + 2), r2 = u16(rgce, p + 4), c1 = u16(rgce, p + 6), c2 = u16(rgce, p + 8); p += 10; stack.push(sheetOf(ixti) + '!' + ref(r1, c1) + ':' + ref(r2, c2)); }
        break;
      }
      case 0x1C: p += b12 ? 8 : 6; stack.push('#REF!'); break; // tRefErr3d
      case 0x1D: p += b12 ? 14 : 10; stack.push('#REF!'); break; // tAreaErr3d
      default:
        complete = false; note = `unknown token 0x${ptg.toString(16)}`; p = rgce.length;
    }
  }
  if (p > rgce.length) { complete = false; note = note || 'formula truncated'; }
  let text = stack.join(' ');
  if (!complete) text += `  [incomplete: ${note}]`;
  return { text, functions, strings, complete };
}

// ---------------------------------------------------------------------------
// BIFF5 / BIFF8 workbook stream
// ---------------------------------------------------------------------------
function readXLUnicodeString(b, o, cch, biff5) {
  // returns { str, next }
  if (biff5) return { str: latin1(b, o, o + cch), next: o + cch };
  const flags = b[o];
  let p = o + 1;
  const hi = flags & 1;
  const rich = flags & 8, ext = flags & 4;
  let runs = 0, extLen = 0;
  if (rich) { runs = u16(b, p); p += 2; }
  if (ext) { extLen = u32(b, p); p += 4; }
  const str = hi ? utf16le(b, p, p + cch * 2) : latin1(b, p, p + cch);
  p += hi ? cch * 2 : cch;
  p += runs * 4 + extLen;
  return { str, next: p };
}

export function parseBiffWorkbook(wb) {
  const warnings = [];
  const res = { biff: null, sheets: [], definedNames: [], formulas: [], cells: [], encrypted: false, warnings, externSheets: [] };
  if (!wb || wb.length < 8) { warnings.push('Workbook stream too short.'); return res; }
  // records
  const recs = [];
  let p = 0, guard = 0;
  while (p + 4 <= wb.length) {
    if (++guard > 2000000) { warnings.push('Too many BIFF records; stopped.'); break; }
    const type = u16(wb, p), len = u16(wb, p + 2);
    if (p + 4 + len > wb.length) { warnings.push(`BIFF record 0x${type.toString(16)} at ${p} runs past the stream end.`); recs.push({ type, off: p, data: wb.subarray(p + 4) }); break; }
    recs.push({ type, off: p, data: wb.subarray(p + 4, p + 4 + len) });
    p += 4 + len;
  }
  const bof = recs[0];
  if (!bof || (bof.type !== 0x0809 && bof.type !== 0x0409 && bof.type !== 0x0209 && bof.type !== 0x0009)) warnings.push('Workbook stream does not start with a BOF record.');
  const vers = bof ? u16(bof.data, 0) : 0;
  const biff5 = vers === 0x0500;
  res.biff = vers === 0x0600 ? 'BIFF8' : biff5 ? 'BIFF5' : `BIFF (version 0x${vers.toString(16)})`;
  const byOffset = new Map(recs.map((r, i) => [r.off, i]));
  // globals substream up to first EOF
  let i = 1;
  const sst = [];
  for (; i < recs.length; i++) {
    const r = recs[i];
    if (r.type === 0x000A) break; // EOF
    if (r.type === 0x002F) { res.encrypted = true; res.encryption = u16(r.data, 0) === 0 ? 'XOR obfuscation' : (u16(r.data, 2) === 1 ? 'RC4' : 'RC4 CryptoAPI'); }
    if (res.encrypted && r.type === 0x0085) {
      // record payloads after FILEPASS are encrypted; only BOUNDSHEET.lbPlyPos stays in clear
      res.sheets.push({ name: `(encrypted sheet ${res.sheets.length + 1})`, type: 'unknown (encrypted)', typeCode: -1, visibility: 'unknown (encrypted)', offset: u32(r.data, 0) });
      continue;
    }
    if (res.encrypted) continue;
    if (r.type === 0x0085) {
      const lbPly = u32(r.data, 0), hs = r.data[4] & 3, dt = r.data[5];
      const cch = r.data[6];
      const name = readXLUnicodeString(r.data, 7, cch, biff5).str;
      res.sheets.push({ name, type: SHEET_TYPES[dt] || `type 0x${dt.toString(16)}`, typeCode: dt, visibility: VISIBILITY[hs] || `state ${hs}`, offset: lbPly });
    }
    if (r.type === 0x0017 && !biff5) { // EXTERNSHEET (BIFF8): cXTI, then XTI[ixSupBook, itabFirst, itabLast]
      const n = u16(r.data, 0);
      for (let k = 0; k < n && 2 + k * 6 + 6 <= r.data.length; k++) res.externSheets.push({ supBook: u16(r.data, 2 + k * 6), first: u16(r.data, 4 + k * 6), last: u16(r.data, 6 + k * 6) });
    }
    if (r.type === 0x0018) { // NAME / LBL
      const d = r.data;
      const grbit = u16(d, 0), cch = d[3], cce = u16(d, 4);
      const builtin = !!(grbit & 0x20), hidden = !!(grbit & 0x01), isMacro = !!(grbit & 0x08) || !!(grbit & 0x04);
      const itab = u16(d, 8);
      let off = 14, name;
      if (biff5) { name = latin1(d, off, off + cch); off += cch; }
      else { const s = readXLUnicodeString(d, off, cch, false); name = s.str; off = s.next; }
      if (builtin) {
        const code = name.charCodeAt(0);
        name = BUILTIN_NAMES[code] ? BUILTIN_NAMES[code] : `builtin_0x${code.toString(16)}`;
      }
      const rgce = d.subarray(off, off + cce);
      res.definedNames.push({ name, builtin, hidden, macro: isMacro, sheetIndex: itab, rgce, autoExec: AUTOEXEC_NAME_RE.test(name) });
    }
    if (r.type === 0x00FC) { // SST with CONTINUE
      const parts = [r.data];
      let j = i + 1;
      while (j < recs.length && recs[j].type === 0x003C) { parts.push(recs[j].data); j++; }
      parseSST(parts, sst, warnings);
    }
  }
  res.sst = sst;
  // sheet names for 3D references: XTI itabFirst -> sheet name
  const sheetNames = res.sheets.map((s) => s.name);
  const extNames = res.externSheets.map((x) => (sheetNames[x.first] != null ? sheetNames[x.first] : `sheet#${x.first}`));
  const ctx = { biff5, names: res.definedNames, sheets: biff5 ? sheetNames : extNames };
  for (const n of res.definedNames) {
    const f = decodeFormula(n.rgce, ctx);
    n.formula = f.text;
    delete n.rgce;
  }
  // sheet substreams
  if (res.encrypted) { warnings.push(`Workbook is encrypted (${res.encryption}); sheet names, defined names and formulas cannot be decoded without decryption.`); return res; }
  for (const sh of res.sheets) {
    let k = byOffset.get(sh.offset);
    if (k == null) { warnings.push(`Sheet "${sh.name}": BOF offset ${sh.offset} does not start a record.`); continue; }
    if (recs[k].type !== 0x0809 && recs[k].type !== 0x0409) warnings.push(`Sheet "${sh.name}": record at its offset is not a BOF.`);
    const isMacro = sh.typeCode === 0x01 || (recs[k].data && u16(recs[k].data, 2) === 0x0040);
    if (isMacro && sh.typeCode !== 0x01) { sh.type = 'Excel 4.0 macro sheet'; sh.typeCode = 0x01; }
    let pending = null;
    for (k = k + 1; k < recs.length; k++) {
      const r = recs[k];
      if (r.type === 0x000A) break;
      if (r.type === 0x0006 || r.type === 0x0406) {
        const d = r.data;
        const rw = u16(d, 0), col = u16(d, 2);
        let value;
        if (u16(d, 12) === 0xFFFF) {
          const t = d[6];
          value = t === 0 ? '(string)' : t === 1 ? (d[8] ? 'TRUE' : 'FALSE') : t === 2 ? '#ERR' : t === 3 ? '""' : undefined;
        } else value = fmtNum(readF64(d, 6));
        const fo = biff5 ? 20 : 20;
        const cce = u16(d, fo);
        const rgce = d.subarray(fo + 2, fo + 2 + cce);
        const f = decodeFormula(rgce, ctx);
        const rec = { sheet: sh.name, sheetType: sh.type, cell: cellName(rw, col), formula: '=' + f.text, functions: f.functions, strings: f.strings, complete: f.complete, value };
        if (isMacro || f.functions.some((fn) => DANGEROUS_XLM.includes(fn))) res.formulas.push(rec);
        pending = value === '(string)' ? rec : null;
      } else if (r.type === 0x0207 && pending) { // STRING result of preceding formula
        const cch = u16(r.data, 0);
        pending.value = JSON.stringify(readXLUnicodeString(r.data, 2, cch, biff5).str);
        pending = null;
      } else if (isMacro && (r.type === 0x00FD || r.type === 0x0204)) { // LABELSST / LABEL in macro sheets
        const rw = u16(r.data, 0), col = u16(r.data, 2);
        let s = '';
        if (r.type === 0x00FD) s = sst[u32(r.data, 6)] ?? `(sst #${u32(r.data, 6)})`;
        else s = biff5 ? latin1(r.data, 8, 8 + u16(r.data, 6)) : readXLUnicodeString(r.data, 8, u16(r.data, 6), false).str;
        res.cells.push({ sheet: sh.name, cell: cellName(rw, col), value: s });
      }
    }
  }
  return res;
}

function parseSST(parts, out, warnings) {
  // Strings may break across CONTINUE records; at a break the next record restarts with a flags byte.
  let pi = 0, p = 8;
  const total = u32(parts[0], 4);
  const cur = () => parts[pi];
  const ensure = () => { while (pi < parts.length && p >= cur().length) { pi++; p = 0; } return pi < parts.length; };
  for (let n = 0; n < total; n++) {
    if (!ensure()) break;
    const cch = u16(cur(), p); p += 2;
    if (!ensure()) break;
    let flags = cur()[p++];
    let runs = 0, ext = 0;
    if (flags & 8) { runs = u16(cur(), p); p += 2; }
    if (flags & 4) { ext = u32(cur(), p); p += 4; }
    let s = '';
    let left = cch;
    while (left > 0) {
      if (!ensure()) break;
      if (p === 0 && s.length) { flags = (flags & ~1) | (cur()[p++] & 1); }
      const hi = flags & 1;
      const avail = hi ? Math.floor((cur().length - p) / 2) : cur().length - p;
      const take = Math.min(left, avail);
      s += hi ? utf16le(cur(), p, p + take * 2) : latin1(cur(), p, p + take);
      p += hi ? take * 2 : take;
      left -= take;
      if (left > 0) { pi++; p = 0; if (pi < parts.length) { flags = (flags & ~1) | (cur()[p++] & 1); } }
    }
    let skip = runs * 4 + ext;
    while (skip > 0 && ensure()) { const t = Math.min(skip, cur().length - p); p += t; skip -= t; }
    out.push(s);
  }
  if (out.length < total) warnings.push(`Shared string table declares ${total} strings, ${out.length} decoded.`);
}

// ---------------------------------------------------------------------------
// OOXML spreadsheets (XML parts)
// ---------------------------------------------------------------------------
function relsFor(entries, part) {
  const i = part.lastIndexOf('/');
  const relPath = part.slice(0, i + 1) + '_rels/' + part.slice(i + 1) + '.rels';
  const d = entries[relPath];
  if (!d) return {};
  const xml = utf8(d);
  const out = {};
  for (const t of xmlFindTags(xml, 'Relationship')) out[t.attrs.Id] = t.attrs;
  return out;
}

function resolveTarget(base, target) {
  if (!target) return '';
  if (target.startsWith('/')) return target.slice(1);
  const parts = base.split('/'); parts.pop();
  for (const seg of target.split('/')) { if (seg === '..') parts.pop(); else if (seg !== '.') parts.push(seg); }
  return parts.join('/');
}

export function parseXlsxMacrosheets(entries) {
  const warnings = [];
  const res = { sheets: [], definedNames: [], formulas: [], cells: [], warnings };
  const wbPart = Object.keys(entries).find((n) => /^xl\/workbook\.xml$/i.test(n));
  const rels = wbPart ? relsFor(entries, wbPart) : {};
  if (wbPart) {
    const xml = utf8(entries[wbPart]);
    for (const t of xmlFindTags(xml, 'sheet')) {
      const rid = t.attrs['r:id'] || Object.entries(t.attrs).find(([k]) => /:id$/.test(k))?.[1];
      const rel = rels[rid] || {};
      const target = resolveTarget(wbPart, rel.Target || '');
      const relType = (rel.Type || '').split('/').pop();
      const type = /macrosheet/i.test(relType) || /macrosheets\//i.test(target) ? 'Excel 4.0 macro sheet' : /chartsheet/i.test(relType) ? 'chart' : /dialogsheet/i.test(relType) ? 'dialog sheet' : 'worksheet';
      const st = (t.attrs.state || 'visible').toLowerCase();
      res.sheets.push({ name: t.attrs.name, type, typeCode: type.startsWith('Excel 4.0') ? 1 : 0, visibility: st === 'veryhidden' ? 'very hidden' : st, part: target });
    }
    const dnRe = /<(?:\w+:)?definedName\b([^>]*)>([\s\S]*?)<\/(?:\w+:)?definedName>/g;
    let m;
    while ((m = dnRe.exec(xml))) {
      const a = xmlAttrs(m[1]);
      const name = a.name || '';
      res.definedNames.push({ name, builtin: name.startsWith('_xlnm.'), hidden: a.hidden === '1' || a.hidden === 'true', macro: a.xlm === '1' || a.function === '1', formula: xmlUnescape(m[2]), autoExec: AUTOEXEC_NAME_RE.test(name) });
    }
  }
  // macro sheets present as parts even if not listed
  const msParts = Object.keys(entries).filter((n) => /^xl\/macrosheets\/[^/]+\.xml$/i.test(n));
  for (const part of msParts) {
    if (!res.sheets.some((s) => s.part === part)) res.sheets.push({ name: part.split('/').pop(), type: 'Excel 4.0 macro sheet', typeCode: 1, visibility: '(not listed in workbook)', part });
  }
  const sharedStrings = [];
  const ssPart = entries['xl/sharedStrings.xml'];
  if (ssPart) {
    const xml = utf8(ssPart);
    const siRe = /<(?:\w+:)?si>([\s\S]*?)<\/(?:\w+:)?si>/g;
    let m;
    while ((m = siRe.exec(xml))) sharedStrings.push(xmlUnescape(m[1].replace(/<(?:\w+:)?rPh\b[\s\S]*?<\/(?:\w+:)?rPh>/g, '').replace(/<[^>]+>/g, '')));
  }
  for (const sh of res.sheets) {
    if (!sh.part || !entries[sh.part]) continue;
    const isMacro = sh.typeCode === 1;
    const xml = utf8(entries[sh.part]);
    const cRe = /<(?:\w+:)?c\b([^>]*?)(?:\/>|>([\s\S]*?)<\/(?:\w+:)?c>)/g;
    let m;
    while ((m = cRe.exec(xml))) {
      const a = xmlAttrs(m[1]);
      const inner = m[2] || '';
      const fm = /<(?:\w+:)?f\b[^>]*?(?:\/>|>([\s\S]*?)<\/(?:\w+:)?f>)/.exec(inner);
      const vm = /<(?:\w+:)?v>([\s\S]*?)<\/(?:\w+:)?v>/.exec(inner);
      let value = vm ? xmlUnescape(vm[1]) : undefined;
      if (value !== undefined && a.t === 's') value = sharedStrings[+value] ?? value;
      if (value !== undefined && a.t === 'b') value = value === '1' ? 'TRUE' : 'FALSE';
      if (fm && fm[1] != null) {
        const ftext = xmlUnescape(fm[1]);
        const functions = [...ftext.matchAll(/([A-Z][A-Z0-9.]*)\s*\(/gi)].map((x) => x[1].toUpperCase());
        const strings = [...ftext.matchAll(/"((?:[^"]|"")*)"/g)].map((x) => x[1].replace(/""/g, '"'));
        if (isMacro || functions.some((fn) => DANGEROUS_XLM.includes(fn))) res.formulas.push({ sheet: sh.name, sheetType: sh.type, cell: a.r || '?', formula: '=' + ftext, functions, strings, complete: true, value });
      } else if (isMacro && value !== undefined) res.cells.push({ sheet: sh.name, cell: a.r || '?', value });
    }
  }
  return res;
}

// ---------------------------------------------------------------------------
// XLSB (BIFF12)
// ---------------------------------------------------------------------------
export function biff12Records(b, warnings) {
  const out = [];
  let p = 0, guard = 0;
  while (p < b.length) {
    if (++guard > 5000000) { warnings.push('Too many BIFF12 records; stopped.'); break; }
    let type = b[p++];
    if (type & 0x80) { type = (type & 0x7F) | ((b[p++] & 0x7F) << 7); }
    let size = 0, shift = 0;
    for (let k = 0; k < 4; k++) { const c = b[p++]; size |= (c & 0x7F) << shift; shift += 7; if (!(c & 0x80)) break; }
    if (p + size > b.length) { warnings.push(`BIFF12 record ${type} runs past the part end.`); break; }
    out.push({ type, data: b.subarray(p, p + size) });
    p += size;
  }
  return out;
}

export function xlWide(b, o) { const n = u32(b, o); if (n > 0x7FFFFFF || o + 4 + n * 2 > b.length) return { str: '', next: b.length }; return { str: utf16le(b, o + 4, o + 4 + n * 2), next: o + 4 + n * 2 }; }

export function parseXlsbWorkbook(entries) {
  const warnings = [];
  const res = { sheets: [], definedNames: [], formulas: [], cells: [], warnings };
  const wbPart = Object.keys(entries).find((n) => /^xl\/workbook\.bin$/i.test(n));
  if (!wbPart) return res;
  const rels = relsFor(entries, wbPart);
  const recs = biff12Records(entries[wbPart], warnings);
  const externSheets = [];
  for (const r of recs) {
    if (r.type === 0x9C) { // BrtBundleSh
      const hs = u32(r.data, 0);
      const rid = xlWide(r.data, 8);
      const name = xlWide(r.data, rid.next);
      const rel = rels[rid.str] || {};
      const target = resolveTarget(wbPart, rel.Target || '');
      const type = /macrosheet/i.test(rel.Type || '') || /macrosheets\//i.test(target) ? 'Excel 4.0 macro sheet' : /chartsheet/i.test(rel.Type || '') ? 'chart' : 'worksheet';
      res.sheets.push({ name: name.str, type, typeCode: type.startsWith('Excel 4.0') ? 1 : 0, visibility: VISIBILITY[hs] || `state ${hs}`, part: target });
    } else if (r.type === 0x016A) { // BrtExternSheet
      const n = u32(r.data, 0);
      for (let k = 0; k < n && 4 + k * 12 + 12 <= r.data.length; k++) externSheets.push({ supBook: u32(r.data, 4 + k * 12), first: u32(r.data, 8 + k * 12) | 0 });
    } else if (r.type === 0x27) { // BrtName
      const grbit = u32(r.data, 0);
      let o = 4 + 1 + 4; // flags, chKey, itab
      const nm = xlWide(r.data, o); o = nm.next;
      const cce = u32(r.data, o); o += 4;
      const rgce = r.data.subarray(o, o + cce);
      const name = nm.str;
      res.definedNames.push({ name, builtin: !!(grbit & 0x20), hidden: !!(grbit & 1), macro: !!(grbit & 0x08), rgce, autoExec: AUTOEXEC_NAME_RE.test(name) });
    }
  }
  const sheetNames = res.sheets.map((s) => s.name);
  const ctx = { biff12: true, names: res.definedNames, sheets: externSheets.map((x) => sheetNames[x.first] ?? `sheet#${x.first}`) };
  for (const n of res.definedNames) { n.formula = decodeFormula(n.rgce, ctx).text; delete n.rgce; }
  for (const sh of res.sheets) {
    const d = entries[sh.part];
    if (!d) continue;
    const isMacro = sh.typeCode === 1;
    let row = 0;
    for (const r of biff12Records(d, warnings)) {
      if (r.type === 0x00) { row = u32(r.data, 0); continue; }
      if (r.type >= 0x08 && r.type <= 0x0B) { // BrtFmlaString/Num/Bool/Error
        const col = u32(r.data, 0);
        let o = 8, value;
        if (r.type === 0x08) { const s = xlWide(r.data, o); value = JSON.stringify(s.str); o = s.next; }
        else if (r.type === 0x09) { value = fmtNum(readF64(r.data, o)); o += 8; }
        else { value = r.type === 0x0A ? (r.data[o] ? 'TRUE' : 'FALSE') : '#ERR'; o += 1; }
        o += 2; // grbitFlags
        const cce = u32(r.data, o); o += 4;
        const f = decodeFormula(r.data.subarray(o, o + cce), ctx);
        if (isMacro || f.functions.some((fn) => DANGEROUS_XLM.includes(fn))) res.formulas.push({ sheet: sh.name, sheetType: sh.type, cell: cellName(row, col), formula: '=' + f.text, functions: f.functions, strings: f.strings, complete: f.complete, value });
      } else if (isMacro && (r.type === 0x07 || r.type === 0x06)) { // BrtCellIsst / BrtCellSt
        const col = u32(r.data, 0);
        res.cells.push({ sheet: sh.name, cell: cellName(row, col), value: r.type === 0x06 ? xlWide(r.data, 8).str : `(shared string #${u32(r.data, 8)})` });
      }
    }
  }
  return res;
}
