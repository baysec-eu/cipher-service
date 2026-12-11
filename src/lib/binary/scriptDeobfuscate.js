// Static script deobfuscation and one-line launcher recognition, shared by the Files view
// (components/binary/lib/core.js) and the Identify engine (analysis/identify). Pure functions,
// no imports, nothing is executed.

// One-line launchers (powershell -enc ..., cmd /c, mshta, wscript, rundll32, regsvr32) are scripts,
// not plain text: [regex, type, language].
export const LAUNCHERS = [
  [/^\s*(?:"?[^"\n]*[\\/])?(?:powershell|pwsh)(?:\.exe)?"?\s+[^\n]*?(?:^|\s)[-/](?:e|ec|en|enc|enco|encodedcommand|c|command|f|file|w|windowstyle|nop|noprofile|noni|noninteractive|ep|executionpolicy)\b/im, 'PowerShell launcher command', 'PowerShell'],
  [/^\s*(?:"?[^"\n]*[\\/])?cmd(?:\.exe)?"?\s+\/[ck]\s/im, 'cmd.exe launcher command', 'Batch'],
  [/^\s*(?:"?[^"\n]*[\\/])?(?:mshta|wscript|cscript|rundll32|regsvr32)(?:\.exe)?"?\s+\S/im, 'Windows script host / LOLBin launcher command', 'Command line'],
];

// Static deobfuscation of script text (nothing is executed). Each pass folds escape characters,
// variables assigned once to literals, string concatenation, the -f format operator, reversed
// strings, character-code arrays and arithmetic, environment-variable slicing, .Replace chains,
// JS escapes / unescape / decodeURIComponent and inline Base64; passes repeat until nothing
// changes (at most 10). Folded literals are re-quoted for their language (VBS "", JS \", PS '').
const ENV_DEFAULTS = { comspec: 'C:\\WINDOWS\\system32\\cmd.exe', windir: 'C:\\WINDOWS', systemroot: 'C:\\WINDOWS', public: 'C:\\Users\\Public', programdata: 'C:\\ProgramData', allusersprofile: 'C:\\ProgramData', programfiles: 'C:\\Program Files', commonprogramfiles: 'C:\\Program Files\\Common Files', systemdrive: 'C:', pathext: '.COM;.EXE;.BAT;.CMD;.VBS;.VBE;.JS;.JSE;.WSF;.WSH;.MSC' };

// Constructs whose result depends on run-time data (keys, files, decryption, loaded code): not statically
// decodable. The text is left as it is and a note names the construct.
const NOT_DECODABLE = [
  ['ps', /ConvertTo-SecureString|SecureStringToBSTR|\[(?:System\.)?Security\.SecureString\]/i, 'SecureString decryption'],
  ['ps', /-bxor\b/i, 'XOR with a key computed at run time'],
  ['ps', /\[(?:System\.)?Security\.Cryptography\.|\bCreateDecryptor\s*\(|\bAesManaged\b|\bRijndaelManaged\b/i, 'decryption with a run-time key'],
  ['ps', /\[(?:System\.)?Reflection\.Assembly\]::Load|\bAdd-Type\b/i, 'code loaded or compiled at run time'],
  ['ps', /\bGet-Content\b|\bReadAllBytes\b|\bReadAllText\b/i, 'data read from a file at run time'],
  ['js', /charCodeAt\s*\([^)]*\)\s*\^|\^\s*\w+\.charCodeAt|fromCharCode\s*\([^)]*\^/i, 'XOR with a key computed at run time'],
  ['js', /crypto\.subtle|CryptoJS\.|\bdecrypt\s*\(/i, 'decryption with a run-time key'],
  ['vbs', /\bXor\b/i, 'XOR with a key computed at run time'],
  ['vbs', /CAPICOM|\.Decrypt\b/i, 'decryption with a run-time key'],
];
/** Notes "not statically decodable: <construct>" for a script (nothing is changed for those constructs). */
export function deobfuscationNotes(text, langHint = '') {
  const lang = deobLang(text || '', langHint);
  return [...new Set(NOT_DECODABLE.filter(([l, re]) => l === lang && re.test(text || '')).map(([, , what]) => `not statically decodable: ${what}`))];
}
// variables that appear on a statement with a not-statically-decodable construct keep their name
function opaqueVars(t, lang) {
  const out = new Set();
  for (const line of t.split(/\r?\n|;/)) {
    if (!NOT_DECODABLE.some(([l, re]) => l === lang && re.test(line))) continue;
    for (const m of line.matchAll(lang === 'ps' ? /\$(\w+)/g : /\b([A-Za-z_]\w*)\b/g)) out.add(lang === 'js' ? m[1] : m[1].toLowerCase());
  }
  return out;
}

function deobPass(t, lang) {
  const used = new Set();
  const q = (v) => (lang === 'vbs' ? `"${v.replace(/"/g, '""')}"` : lang === 'js' ? `"${v.replace(/\\/g, '\\\\').replace(/"/g, '\\"')}"` : lang === 'bat' ? v : `'${v.replace(/'/g, "''")}'`);
  const unq = (lit) => { const c = lit[0], inner = lit.slice(1, -1); return c === '"' ? (lang === 'vbs' ? inner.replace(/""/g, '"') : lang === 'js' ? inner.replace(/\\(["'\\])/g, '$1') : inner.replace(/`"/g, '"').replace(/""/g, '"')) : inner.replace(/''/g, "'"); };
  const LIT = lang === 'vbs' ? `"(?:[^"\\n]|"")*"` : lang === 'js' ? `"(?:[^"\\\\\\n]|\\\\.)*"|'(?:[^'\\\\\\n]|\\\\.)*'` : `'(?:[^'\\n]|'')*'|"(?:[^"\\n\`]|""|\`.)*"`;
  const R = (src, flags = 'gi') => new RegExp(src, flags);
  const codes = (list) => { const out = []; for (const x of String(list).split(/[,\s+]+/)) { if (!x) continue; let n; try { n = /^[\d+\-*()\s]+$/.test(x) ? Function(`"use strict";return (${x})`)() : NaN; } catch { n = NaN; } if (/^0x/i.test(x)) n = parseInt(x, 16); if (!(n >= 0 && n < 0x110000)) return null; out.push(String.fromCodePoint(n)); } return out.join(''); };
  const step = (name, re, fn) => { const n = t.replace(re, (...m) => { const r = fn(...m); return r == null ? m[0] : r; }); if (n !== t) { used.add(name); t = n; } };
  // escapes: PowerShell backticks before letters (not `n `t ... escapes followed by non-letters), cmd carets
  step('escape characters', /`(?=[A-Za-z0-9-])/g, (m, off, str) => (/[0abfnrtv]/.test(str[off + 1]) && !/[A-Za-z]/.test(str[off + 2] || '') ? null : ''));
  step('escape characters', /(\w)\^(?=\w)/g, (m, a) => a);
  // JS string escapes and unescape / decodeURIComponent
  if (lang === 'js') {
    step('JS escapes', /"((?:[^"\\\n]|\\.)*\\(?:x[0-9a-f]{2}|u[0-9a-f]{4}|[0-7]{1,3})(?:[^"\\\n]|\\.)*)"/gi, (m, inner) => { try { const v = inner.replace(/\\x([0-9a-f]{2})|\\u([0-9a-f]{4})|\\([0-7]{1,3})|\\(.)/gi, (x, h, u, o, c) => (h ? String.fromCharCode(parseInt(h, 16)) : u ? String.fromCharCode(parseInt(u, 16)) : o ? String.fromCharCode(parseInt(o, 8)) : c)); return q(v); } catch { return null; } });
    step('unescape', /\b(?:unescape|decodeURIComponent|decodeURI)\s*\(\s*("(?:[^"\\\n]|\\.)*"|'(?:[^'\\\n]|\\.)*')\s*\)/g, (m, lit) => { try { return q(decodeURIComponent(unq(lit).replace(/%(?![0-9a-f]{2})/gi, '%25'))); } catch { return null; } });
    // arguments may hold balanced arithmetic groups, (72+1); the closing parenthesis of an enclosing call stays outside
    step('character codes', /String\.fromCharCode\s*\(((?:[\d\s,x+\-*]|\([\d\s,x+\-*]*\))+)\)/gi, (m, l) => { const d = codes(l); return d == null ? null : q(d); });
    step('reversed string', R(`(${LIT})\\.split\\((['"])\\2\\)\\.reverse\\(\\)\\.join\\((['"])\\3\\)`), (m, lit) => q([...unq(lit)].reverse().join('')));
  }
  if (lang === 'vbs') {
    step('character codes', /ChrW?[ \t]*\([ \t]*[\d+\-* ]+[ \t]*\)(?:[ \t]*&[ \t]*ChrW?[ \t]*\([ \t]*[\d+\-* ]+[ \t]*\))+/gi, (m) => { const d = codes(m.replace(/ChrW?\s*\(|\)|&/gi, ' ')); return d == null ? null : q(d); });
    step('reversed string', R(`StrReverse\\s*\\(\\s*(${LIT})\\s*\\)`), (m, lit) => q([...unq(lit)].reverse().join('')));
  }
  if (lang === 'ps') {
    // variables assigned exactly once to a literal: $a='...'
    const vars = {};
    for (const m of t.matchAll(R(`\\$(\\w+)[ \\t]*=[ \\t]*(${LIT})[ \\t]*(?=[;\\r\\n]|$)`))) { const k = m[1].toLowerCase(); vars[k] = k in vars ? null : unq(m[2]); }
    // any other assignment (compound, non-literal, loop variable) makes the value unknown: stop substituting it
    for (const m of t.matchAll(R(`\\$(\\w+)[ \\t]*([-+*/]?=)(?!=)[ \\t]*([^\\r\\n;]*)`))) { const k = m[1].toLowerCase(); if (m[2] !== '=' || !R(`^(?:${LIT})[ \\t]*$`).test(m[3])) vars[k] = null; }
    for (const k of opaqueVars(t, lang)) vars[k] = null;
    step('reversed string', /\$(\w+)\[-1\.\.-\(\$\1\.Length\)\]/gi, (m, v) => (vars[v.toLowerCase()] != null ? q([...vars[v.toLowerCase()]].reverse().join('')) : null));
    step('variable substitution', /\$(\w+)(?![ \t]*[-+*/]?=(?!=))(?![\w[.:])/g, (m, v) => (vars[v.toLowerCase()] != null ? q(vars[v.toLowerCase()]) : null));
    step('reversed string', R(`(${LIT})\\[-1\\.\\.-\\(?(?:\\d+|\\1\\.Length)\\)?\\]`), (m, lit) => q([...unq(lit)].reverse().join('')));
    step('environment slicing', /\$env:(\w+)\[([\d,\s]+)\]\s*-join\s*(['"])\3/gi, (m, v, idx) => { const val = ENV_DEFAULTS[v.toLowerCase()]; if (!val) return null; return q(idx.split(',').map((x) => val[+x] || '').join('')); });
    step('format operator', R(`(${LIT})\\s*-f\\s*((?:${LIT})(?:\\s*,\\s*(?:${LIT}))*)`), (m, fmt, args) => { const list = [...args.matchAll(R(LIT))].map((x) => unq(x[0])); return q(unq(fmt).replace(/\{(\d+)\}/g, (x, n) => list[+n] ?? x)); });
    step('character codes', /\(\s*\(?([\d\s,]+)\)?\s*\|\s*(?:%|ForEach-Object)\s*\{\s*\[char\]\s*\(?\$_\)?\s*\}\s*\)/gi, (m, l) => { const d = codes(l); return d == null ? null : q(d); });
    step('character codes', /\[string\]::join\(\s*(['"])\1\s*,\s*(['"][^'"]*['"])\s*\)/gi, (m, e, lit) => lit);
    step('character codes', /\(?\s*\[char\[\]\]\s*\(?([\d\s,x]+)\)?\s*\)?\s*-join\s*(['"])\2/gi, (m, l) => { const d = codes(l); return d == null ? null : q(d); });
    step('character codes', /-join\s*\(?\s*\[char\[\]\]\s*\(?([\d\s,x]+)\)?\s*\)?/gi, (m, l) => { const d = codes(l); return d == null ? null : q(d); });
    step('character codes', /(?:\[char\]\s*\(?\s*[\dx+\-* ]+\s*\)?\s*\+?\s*){2,}/gi, (m) => { const d = codes(m.replace(/\[char\]/gi, ' ').replace(/\+(?=\s*\[)/g, ' ')); return d == null ? null : q(d); });
    step('join', R(`-join\\s*\\(\\s*(${LIT})\\s*\\)`), (m, lit) => lit);
    step('.Replace', R(`(${LIT})\\.Replace\\(\\s*(${LIT})\\s*,\\s*(${LIT})\\s*\\)`), (m, a, b, c) => q(unq(a).split(unq(b)).join(unq(c))));
    step('.Replace', R(`(${LIT})\\s*-replace\\s*(${LIT})\\s*,\\s*(${LIT})`), (m, a, b, c) => { try { return q(unq(a).replace(new RegExp(unq(b), 'g'), unq(c))); } catch { return null; } });
  }
  if (lang === 'bat') {
    const vars = { ...ENV_DEFAULTS };
    for (const m of t.matchAll(/\bset\s+"?(\w+)=([^&"\r\n]*)"?/gi)) vars[m[1].toLowerCase()] = m[2];
    step('variable substitution', /%(\w+)%/g, (m, v) => (vars[v.toLowerCase()] != null && !/^(~|\d)/.test(v) ? vars[v.toLowerCase()] : null));
    step('environment slicing', /%(\w+):~(-?\d+)(?:,(-?\d+))?%/g, (m, v, a, b) => { const val = vars[v.toLowerCase()]; if (val == null) return null; let st = +a < 0 ? val.length + +a : +a; let en = b == null ? val.length : +b < 0 ? val.length + +b : st + +b; return val.slice(st, en); });
  }
  // inline Base64 (PowerShell GetString(FromBase64String('...')), atob)
  const b64 = (str) => { try { const raw = atob(str); const u = Uint8Array.from(raw, (c) => c.charCodeAt(0)); const u16 = u.length > 4 && u[1] === 0 && u[3] === 0 ? new TextDecoder('utf-16le').decode(u) : null; const txt = u16 || new TextDecoder('utf-8', { fatal: true }).decode(u); return /^[\x09\x0a\x0d\x20-\x7e]*$/.test(txt) ? txt : null; } catch { return null; } };
  step('Base64', R(`(?:\\[(?:System\\.)?Text\\.Encoding\\]::\\w+\\.GetString\\(\\s*)?\\[(?:System\\.)?Convert\\]::FromBase64String\\(\\s*(${LIT})\\s*\\)(?:\\s*\\))?`), (m, lit) => { const d = b64(unq(lit).replace(/\s/g, '')); return d == null ? null : q(d); });
  step('Base64', R(`\\batob\\s*\\(\\s*(${LIT})\\s*\\)`), (m, lit) => { const d = b64(unq(lit)); return d == null ? null : q(d); });
  // string concatenation of literals (same quoting)
  // literals on one statement only (a VBS line continuation " _" counts as the same statement)
  if (lang !== 'bat') for (let k = 0; k < 6; k++) step('concatenation', R(`(${LIT})[ \\t]*(?:_[ \\t]*\\r?\\n[ \\t]*)?[+&][ \\t]*(?:_[ \\t]*\\r?\\n[ \\t]*)?(${LIT})`), (m, a, b) => q(unq(a) + unq(b)));
  if (lang === 'js') {
    const vars = {};
    for (const m of t.matchAll(R(`\\b(?:var|let|const)\\s+(\\w+)\\s*=\\s*(${LIT})\\s*;`))) { const k = m[1]; vars[k] = k in vars ? null : unq(m[2]); }
    for (const m of t.matchAll(/(?<![\w.])(\w+)[ \t]*([-+*/]=|=(?!=))/g)) { const k = m[1]; if (k in vars && (m[2] !== '=' || !new RegExp(`\\b(?:var|let|const)\\s+${k}\\s*=`).test(t.slice(Math.max(0, m.index - 6), m.index + k.length + 3)))) vars[k] = null; }
    for (const k of opaqueVars(t, lang)) vars[k] = null;
    step('variable substitution', /\beval\s*\(\s*(\w+)\s*\)/g, (m, v) => (vars[v] != null ? `eval(${q(vars[v])})` : null));
  }
  // execution wrappers around a folded literal: show the code they run
  if (lang === 'js') step('payload', R(`\\beval[ \\t]*\\([ \\t]*(${LIT})[ \\t]*\\)`), (m, lit) => unq(lit));
  if (lang === 'ps') {
    step('payload', R(`&[ \\t]*\\(?[ \\t]*(['"])(?:iex|Invoke-Expression)\\1[ \\t]*\\)?[ \\t]*(${LIT})`), (m, qq, lit) => unq(lit));
    step('payload', R(`(?<![\\w'"$-])(?:iex|Invoke-Expression)(?=[ \\t(])[ \\t]*(?:\\([ \\t]*(${LIT})[ \\t]*\\)|(${LIT}))`), (m, a, b) => unq(a || b));
  }
  if (lang === 'vbs') {
    const vars = {};
    for (const m of t.matchAll(R(`^[ \\t]*(\\w+)[ \\t]*=[ \\t]*(${LIT})[ \\t]*\\r?$`, 'gim'))) { const k = m[1].toLowerCase(); vars[k] = k in vars ? null : unq(m[2]); }
    // any other assignment of the variable (non-literal, loop counter) makes its value unknown
    for (const m of t.matchAll(R(`^[ \\t]*(?:Set[ \\t]+|For[ \\t]+)?(\\w+)[ \\t]*=[ \\t]*([^\\r\\n]*)`, 'gim'))) { const k = m[1].toLowerCase(); if (!R(`^(?:${LIT})[ \\t]*$`).test(m[2])) vars[k] = null; }
    for (const k of opaqueVars(t, lang)) vars[k] = null;
    step('variable substitution', /\b(Execute|ExecuteGlobal|Eval)[ \t]+\(?[ \t]*(\w+)[ \t]*\)?[ \t]*$/gim, (m, kw, v) => (vars[v.toLowerCase()] != null ? `${kw} ${q(vars[v.toLowerCase()])}` : null));
    step('payload', R(`\\b(?:Execute|ExecuteGlobal|Eval)[ \\t]*(?:\\([ \\t]*(${LIT})[ \\t]*\\)|(${LIT}))`), (m, a, b) => unq(a || b));
  }
  return { text: t, used: [...used] };
}

function deobLang(text, langHint) {
  return /vb/i.test(langHint) ? 'vbs' : /jscript|javascript|\bjs\b/i.test(langHint) ? 'js' : /batch|cmd/i.test(langHint) ? 'bat' : /powershell/i.test(langHint) ? 'ps'
    : /\bExecute\b|\bChrW?\(|\bDim\b|WScript\.CreateObject/i.test(text) ? 'vbs' : /\bvar\b|\beval\s*\(|function\s*\(/.test(text) ? 'js' : /^\s*@?echo\s+off|^\s*set\s+\w+=|%\w+(?::~[-\d,]+)?%/im.test(text) && !/\$\w+/.test(text) ? 'bat' : 'ps';
}

/** Layers of static deobfuscation: [{ kind (transforms applied), text }], at most 10, each a fixpoint step. */
export function deobfuscateLayers(text, langHint = '') {
  if (!text || text.length > 2 * 1024 * 1024) return [];
  const lang = deobLang(text, langHint);
  const out = [];
  let cur = text;
  for (let k = 0; k < 10; k++) {
    const r = deobPass(cur, lang);
    if (r.text === cur || !r.used.length) break;
    out.push({ kind: r.used.join(', '), text: r.text });
    cur = r.text;
    if (cur.length > 4 * 1024 * 1024) break;
  }
  return out;
}

/** Final deobfuscated text, or null when nothing changed meaningfully. */
export function deobfuscate(text, langHint = '') {
  const L = deobfuscateLayers(text, langHint);
  return L.length ? L[L.length - 1].text : null;
}
