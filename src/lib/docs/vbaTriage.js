import { trimEndSet } from '../util/trimEnd.js';
/**
 * Static VBA macro triage: auto-execution triggers, behaviour-grouped suspicious
 * keywords, IoC extraction and safe static string decoding.
 *
 * triageVba(modules) where modules = [{ name, source }] ->
 *   { autoExec: [{ keyword, description, modules[] }], suspicious: { group: [{ keyword, description, count, modules[] }] },
 *     iocs: { urls[], ips[], files[], executables[], emails[] }, decoded: [{ kind, encoded, decoded, module }],
 *     obfuscation: { chrCalls, strReverse, xor, concatenations, longStrings }, verdict: { level, line, reasons[], evidence[] },
 *     behaviours: { id: { label, evidence: [{ module, text }] } }, eventHandlers: [{ keyword, modules[], kind }], declares: [...] }
 *
 * Auto-execution means document / application lifecycle entry points only
 * (AutoOpen, Document_Open, Workbook_Open, Auto_Close, ...), defined as a
 * procedure, plus the few ActiveX events known to fire on open when the
 * control sits on the document itself. UserForm and control handlers
 * (*_Click, *_Change, UserForm_Initialize) run only when a form is shown or the
 * user acts, so they are listed as event handlers, not auto-execution.
 * Capabilities come from real API / object usage (CreateObject("WScript.Shell"),
 * GetObject("winmgmts:..."), the Shell function, Declare ... Lib imports), not
 * from bare keywords; the keyword table is kept for reference and marks
 * ambiguous words that have no supporting context.
 */

const AUTOEXEC = [
  ['Runs when the Word document is opened', ['AutoExec', 'AutoOpen', 'DocumentOpen', 'Document_Open']],
  ['Runs when the Word document is closed', ['AutoExit', 'AutoClose', 'Document_Close', 'DocumentBeforeClose', 'Document_BeforeClose']],
  ['Runs when a new Word document is created from the template', ['AutoNew', 'Document_New', 'NewDocument']],
  ['Runs when the Excel workbook or add-in is opened', ['Auto_Open', 'Workbook_Open', 'Workbook_Activate', 'Workbook_AddinInstall']],
  ['Runs when the Excel workbook or add-in is closed', ['Auto_Close', 'Workbook_Close', 'Workbook_BeforeClose', 'Workbook_Deactivate', 'Workbook_AddinUninstall']],
  ['Runs when the Outlook session starts', ['Application_Startup']],
  ['Runs when the Visio document is opened', ['Document_DocumentOpened']],
];
// ActiveX events that fire without user action when the control is placed on
// the document (InkPicture painting, WebBrowser navigation, layout). Counted as
// auto-execution only in document modules, never in UserForms.
const ACTIVEX_AUTORUN = /^\w+_(Painted|Painting|DocumentComplete|NavigateComplete2|BeforeNavigate2|DownloadBegin|DownloadComplete|ProgressChange|StatusTextChange|TitleChange|PropertyChange|SetSecureLockIcon|Layout|BeforeScriptExecute|FileDownload|NavigateError|OnConnecting)$/i;
// Other event handlers: run when the user edits, clicks or a form is shown.
const EVENT_HANDLER = /^\w+_(Click|DblClick|Change|AfterUpdate|BeforeUpdate|Enter|Exit|KeyDown|KeyUp|KeyPress|MouseDown|MouseUp|MouseMove|MouseHover|MouseEnter|MouseLeave|GotFocus|LostFocus|Initialize|Activate|Deactivate|Resize|Terminate|QueryClose|Calculate|SelectionChange|BeforeDoubleClick|BeforeRightClick|SheetChange|SheetActivate|SheetCalculate|SheetSelectionChange|BeforeSave|AfterSave|BeforePrint|NewSheet|ItemSend|NewMail|NewMailEx|Reminder|Scroll|SpinUp|SpinDown|ContentControlOnEnter|ContentControlOnExit|FollowHyperlink|Error|Timer|Load|Unload|OnSlideShowPageChange)$/i;

// group -> [[description, keywords...]]
export const KEYWORD_GROUPS = {
  'Process execution': [
    ['May run an executable file or a system command', 'Shell', 'vbNormal', 'vbNormalFocus', 'vbHide', 'vbMinimizedFocus', 'vbMaximizedFocus', 'vbNormalNoFocus', 'vbMinimizedNoFocus', 'WScript.Shell', 'Run', 'ShellExecute', 'ShellExecuteA', 'ShellExecuteW', 'shell32', 'InvokeVerb', 'InvokeVerbEx', 'DoIt', 'WinExec', 'CreateProcess', 'CreateProcessA', 'CreateProcessW', 'Exec'],
    ['May run an application through the Shell.Application object', 'Shell.Application', 'ShellExecuteEx'],
    ['May run a DLL through the Control Panel', 'ControlPanelItem'],
    ['May run an executable or a command on macOS', 'MacScript', 'AppleScript', 'AppleScriptTask'],
    ['May run a command through Excel 4.0 macro functions', 'ExecuteExcel4Macro', 'EXEC', 'CALL', 'REGISTER'],
    ['May run another macro or procedure indirectly', 'Application.Run', 'CallByName'],
  ],
  'Download / network': [
    ['May download files from the Internet', 'URLDownloadToFile', 'URLDownloadToFileA', 'URLDownloadToFileW', 'Msxml2.XMLHTTP', 'Microsoft.XMLHTTP', 'MSXML2.ServerXMLHTTP', 'WinHttp.WinHttpRequest', 'WinHttpRequest', 'XMLHTTP', 'ServerXMLHTTP', 'User-Agent', 'responseBody', 'responseText', 'InternetOpen', 'InternetOpenA', 'InternetOpenUrl', 'InternetOpenUrlA', 'InternetReadFile', 'HttpSendRequest', 'BITSAdmin', 'certutil'],
    ['May download files using PowerShell', 'Net.WebClient', 'DownloadFile', 'DownloadString', 'DownloadData', 'Invoke-WebRequest', 'Start-BitsTransfer', 'iwr'],
  ],
  'File system': [
    ['May open a file', 'Open'],
    ['May write to a file (if combined with Open)', 'Write', 'Put', 'Output', 'Print #'],
    ['May read or write a binary file (if combined with Open)', 'Binary'],
    ['May copy a file', 'FileCopy', 'CopyFile', 'CopyHere', 'CopyFolder'],
    ['May move a file', 'MoveHere', 'MoveFile', 'MoveFolder', 'Name'],
    ['May delete a file', 'Kill', 'DeleteFile', 'DeleteFolder'],
    ['May create a text or binary file', 'CreateTextFile', 'ADODB.Stream', 'WriteText', 'SaveToFile', 'OpenTextFile'],
    ['May create a directory', 'MkDir', 'CreateFolder'],
    ['Uses the file system object', 'Scripting.FileSystemObject', 'FileSystemObject'],
    ['May save the current workbook or document under another name', 'ActiveWorkbook.SaveAs', 'SaveAs2', 'SaveAs'],
  ],
  'Registry': [
    ['May read or write registry keys', 'RegOpenKeyExA', 'RegOpenKeyEx', 'RegCloseKey', 'RegSetValueEx', 'RegSetValueExA', 'RegCreateKeyEx', 'RegWrite', 'RegDelete', 'HKEY_CURRENT_USER', 'HKEY_LOCAL_MACHINE', 'HKCU', 'HKLM'],
    ['May read registry keys', 'RegQueryValueExA', 'RegQueryValueEx', 'RegRead', 'GetSetting', 'SaveSetting'],
  ],
  'WMI': [
    ['May run commands or query the system through WMI', 'winmgmts', 'Win32_Process', 'Win32_ProcessStartup', 'ExecQuery', 'SWbemLocator', 'WbemScripting', 'ConnectServer', 'Win32_ScheduledJob', 'Create'],
    ['May get an object from a running instance or moniker', 'GetObject'],
  ],
  'PowerShell': [
    ['May run PowerShell commands', 'PowerShell', 'pwsh', 'noexit', 'ExecutionPolicy', 'noprofile', 'command', 'EncodedCommand', 'invoke-command', 'scriptblock', 'Invoke-Expression', 'IEX', 'AuthorizationManager', 'FromBase64String', 'WindowStyle'],
    ['May run an executable or create objects from PowerShell', 'Start-Process', 'New-Object'],
  ],
  'Win32 API declarations': [
    ['May call functions from a DLL (Declare ... Lib)', 'Lib', 'Declare', 'PtrSafe'],
    ['May call functions from a library on macOS', 'libc.dylib', 'dylib'],
    ['May inject code into another process', 'CreateThread', 'CreateRemoteThread', 'CreateUserThread', 'VirtualAlloc', 'VirtualAllocEx', 'RtlMoveMemory', 'WriteProcessMemory', 'SetContextThread', 'QueueApcThread', 'QueueUserAPC', 'WriteVirtualMemory', 'VirtualProtect', 'NtAllocateVirtualMemory', 'ZwAllocateVirtualMemory', 'OpenProcess', 'ResumeThread'],
    ['May run shellcode in memory through a callback', 'SetTimer', 'CallWindowProc', 'CallWindowProcA', 'EnumSystemLanguageGroupsW', 'EnumSystemLanguageGroupsA', 'EnumDateFormats', 'EnumDateFormatsW', 'EnumDateFormatsExEx', 'EnumWindows', 'EnumChildWindows'],
  ],
  'Obfuscation': [
    ['May build strings character by character', 'Chr', 'ChrB', 'ChrW', 'Chr$', 'ChrW$', 'AscW', 'Asc'],
    ['May reverse or transform strings', 'StrReverse', 'Replace', 'StrConv', 'Xor'],
    ['May decode Base64 through XML objects', 'bin.base64', 'nodeTypedValue', 'Base64Decode', 'DecodeBase64'],
    ['May hide data in document variables, properties or controls', 'Variables', 'BuiltInDocumentProperties', 'CustomDocumentProperties', 'ControlTipText', 'AlternativeText', 'Tag'],
  ],
  'Environment probing / anti-sandbox': [
    ['May read environment variables', 'Environ', 'Environ$', 'Win32_Environment', 'Environment', 'ExpandEnvironmentStrings', 'HKCU\\Environment', 'HKEY_CURRENT_USER\\Environment'],
    ['May detect virtualisation or sandboxes', 'VIRTUAL', 'VMWARE', 'VBOX', 'VirtualBox', 'QEMU', 'Xen', 'SbieDll.dll', 'SandboxieControlWndClass', 'Win32_ComputerSystem', 'Win32_BIOS', 'Win32_DiskDrive', 'Manufacturer', 'SerialNumber', 'NumberOfProcessors', 'GetVolumeInformation', 'GetVolumeInformationA', 'SYSTEM\\ControlSet001\\Services\\Disk\\Enum'],
    ['May check user activity or document history to evade analysis', 'RecentFiles', 'MouseAvailable', 'Application.UserName', 'UserName', 'ComputerName', 'GetTickCount', 'Sleep', 'Wait', 'OnTime'],
    ['May hide the application window', 'Application.Visible', 'ShowWindow', 'SW_HIDE', 'DisplayAlerts', 'ScreenUpdating', 'EnableEvents'],
  ],
  'Security tampering / self-modification': [
    ['May disable macro security or Protected View', 'AccessVBOM', 'VBAWarnings', 'ProtectedView', 'DisableAttachementsInPV', 'DisableInternetFilesInPV', 'DisableUnsafeLocationsInPV', 'blockcontentexecutionfrominternet', 'AutomationSecurity'],
    ['May modify VBA code (self-modification or propagation)', 'VBProject', 'VBComponents', 'CodeModule', 'AddFromString', 'AddFromFile', 'InsertLines', 'DeleteLines'],
    ['May modify Excel 4.0 macro formulas at runtime', 'FORMULA.FILL', 'FORMULA'],
  ],
  'Office / COM automation': [
    ['May create an OLE / COM object', 'CreateObject'],
    ['May send keystrokes to another application', 'SendKeys', 'AppActivate'],
    ['May enumerate application windows', 'Windows', 'FindWindow', 'FindWindowA'],
    ['May change the startup path', 'Application.AltStartupPath', 'StartupPath'],
  ],
};

const REGEX_GROUPS = [
  ['Obfuscation', 'May use document variables to store and hide data', /\.\s*Variables\b/gi, '.Variables'],
  ['Win32 API declarations', 'May run an executable or command on macOS (with libc.dylib)', /\b(system|popen|exec[lv][ep]?)\b/g, null],
];

const KW_INDEX = (() => {
  const out = [];
  for (const [group, entries] of Object.entries(KEYWORD_GROUPS)) {
    for (const [desc, ...kws] of entries) {
      for (const kw of kws) {
        const esc = kw.replace(/[.*+?^${}()|[\]\\]/g, '\\$&').replace(/\\ /g, '\\s*').replace(/ /g, '\\s*');
        const pre = /^\w/.test(kw) ? '(?<![\\w])' : '';
        const post = /\w$/.test(kw) ? '(?![\\w])' : '';
        out.push({ group, desc, kw, re: new RegExp(pre + esc + post, 'gi') });
      }
    }
  }
  return out;
})();

// Bare words that mean something only with supporting code in the same
// module. Without the context they are listed under AMBIGUOUS_GROUP and do not
// count as a capability.
const AMBIGUOUS_GROUP = 'Ambiguous keywords (no capability on their own)';
const OPEN_FOR = /^\s*Open\s+.+?\s+For\s+(Binary|Output|Append|Random|Input)\b/im;
const XLM_IN_STRING = /ExecuteExcel4Macro\s*\(\s*"[^"\n]*\b(EXEC|CALL|REGISTER)\s*\(|"=?\s*(EXEC|CALL|REGISTER)\s*\(/i;
const AMBIGUOUS = {
  create: /winmgmts|Win32_Process|SWbem|WbemScripting/i,
  run: /WScript\.Shell|Shell\.Application/i,
  exec: /WScript\.Shell|Win32_Process/i,
  windows: /FindWindow|EnumWindows|\bWindows\s*\(|Application\.Windows\b/i,
  name: /^\s*Name\s+\S.*\s+As\s+\S/im,
  open: OPEN_FOR,
  write: OPEN_FOR,
  put: OPEN_FOR,
  output: OPEN_FOR,
  binary: OPEN_FOR,
  'print #': OPEN_FOR,
  call: XLM_IN_STRING,
  register: XLM_IN_STRING,
  formula: XLM_IN_STRING,
  'formula.fill': XLM_IN_STRING,
  command: /powershell|pwsh|cmd(\.exe)?\s*\/c/i,
  doit: /Shell\.Application|InvokeVerb/i,
  tag: /\.Tag\s*[^=]|=\s*\w+\.Tag\b/i,
  environment: /WScript\.Shell|Win32_Environment/i,
};

// ---------------------------------------------------------------------------
// IoCs
// ---------------------------------------------------------------------------
const URL_RE = /\b(?:https?|ftp|ftps|hxxps?|wss?):\/\/[A-Za-z0-9\-._~:/?#[\]@!$&'()*+,;=%]+/gi;
const IP_RE = /\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b/g;
const EXE_RE = /\b[\w\-. ]{0,60}?[\w\-]+\.(?:exe|dll|scr|pif|com|cpl|bat|cmd|vbs|vbe|js|jse|wsf|wsh|ps1|psm1|hta|jar|lnk|msi|msp|reg|sct|inf|chm|iso|img)\b/gi;
const FILE_RE = /\b[\w\-]+\.(?:docx?|docm|dotm|xlsx?|xlsm|xlsb|xla|xlam|pptx?|pptm|rtf|pdf|zip|rar|7z|cab|tmp|dat|bin|txt|log|ini|xml|html?|php|asp|aspx)\b/gi;
const EMAIL_RE = /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,24}\b/g;

function uniq(a) { return [...new Set(a)]; }

export function extractIocs(text) {
  const urls = uniq((text.match(URL_RE) || []).map((u) => trimEndSet(u, '"\'),;')));
  const ips = uniq(text.match(IP_RE) || []).filter((ip) => !/^0\.|^255\.255\.255\./.test(ip) && !/^\d+\.0\.0\.0$/.test(ip));
  // a name ending in .com is a domain unless it sits in a file path (after a
  // backslash or slash that is not part of a URL)
  const exeHits = [];
  EXE_RE.lastIndex = 0;
  let em;
  while ((em = EXE_RE.exec(text))) {
    const v = em[0].trim();
    if (/\.com$/i.test(v)) {
      const before = text.slice(Math.max(0, em.index - 300), em.index + em[0].length - v.length);
      const prev = before.slice(-1);
      const urlish = /(?:https?|ftp|hxxps?):\/\/[^\s"']*$/i.test(before) || /@[^\s"']*$/.test(before) || /www\.?$/i.test(before);
      if (!(prev === '\\' || (prev === '/' && !urlish))) continue;
      if (urlish) continue;
    }
    exeHits.push(v);
  }
  const executables = uniq(exeHits.filter((s) => !/^(wscript\.shell|shell\.application|scripting\.filesystemobject)$/i.test(s)));
  const files = uniq((text.match(FILE_RE) || []).map((s) => s.trim()));
  const emails = uniq(text.match(EMAIL_RE) || []);
  return { urls, ips, executables, files, emails };
}

// ---------------------------------------------------------------------------
// Safe static decoding
// ---------------------------------------------------------------------------
function printableRatio(s) {
  if (!s.length) return 0;
  let n = 0;
  for (const ch of s) { const c = ch.charCodeAt(0); if (c === 9 || c === 10 || c === 13 || (c >= 32 && c < 127)) n++; }
  return n / s.length;
}

function b64decode(s) {
  try {
    const bin = typeof atob === 'function' ? atob(s) : Buffer.from(s, 'base64').toString('latin1');
    return bin;
  } catch { return null; }
}

function evalNum(expr) {
  // integers, &H hex, &O octal, + - * \ / Mod Xor, parentheses; returns integer or null
  const src = expr.replace(/\s+/g, ' ').trim();
  if (!/^[\d\s+\-*/\\()&HhOoXxMmDdRr]+$/.test(src.replace(/\bxor\b|\bmod\b/gi, ''))) return null;
  let p = 0;
  const s = src;
  const ws = () => { while (s[p] === ' ') p++; };
  const num = () => {
    ws();
    if (s[p] === '(') { p++; const v = expr0(); ws(); if (s[p] !== ')') throw 0; p++; return v; }
    if (s[p] === '-') { p++; return -num(); }
    if (s[p] === '+') { p++; return num(); }
    let m = /^&[Hh]([0-9A-Fa-f]+)&?/.exec(s.slice(p));
    if (m) { p += m[0].length; return parseInt(m[1], 16); }
    m = /^&[Oo]([0-7]+)&?/.exec(s.slice(p));
    if (m) { p += m[0].length; return parseInt(m[1], 8); }
    m = /^\d+/.exec(s.slice(p));
    if (m) { p += m[0].length; return parseInt(m[0], 10); }
    throw 0;
  };
  const term = () => {
    let v = num();
    for (;;) {
      ws();
      if (s[p] === '*') { p++; v *= num(); }
      else if (s[p] === '/' || s[p] === '\\') { p++; const d = num(); if (!d) throw 0; v = Math.trunc(v / d); }
      else if (/^mod\b/i.test(s.slice(p))) { p += 3; const d = num(); if (!d) throw 0; v %= d; }
      else return v;
    }
  };
  const add = () => {
    let v = term();
    for (;;) { ws(); if (s[p] === '+') { p++; v += term(); } else if (s[p] === '-') { p++; v -= term(); } else return v; }
  };
  const expr0 = () => {
    let v = add();
    for (;;) { ws(); if (/^xor\b/i.test(s.slice(p))) { p += 3; v ^= add(); } else return v; }
  };
  try { const v = expr0(); ws(); return p === s.length ? v : null; } catch { return null; }
}

/**
 * Concatenations of Chr()/ChrW()/ChrB() calls with literal strings joined by & or +,
 * e.g. Chr(104) & Chr(116) & "tp". Returns [{ encoded, decoded }].
 */
function decodeChrRuns(src) {
  const out = [];
  const piece = String.raw`(?:Chr[WB]?\$?\s*\(\s*[^()"]{1,40}?(?:\([^()"]{0,20}\)[^()"]{0,20})?\s*\)|"(?:[^"\n]|"")*")`;
  const re = new RegExp(`${piece}(?:\\s*[&+]\\s*(?:_\\s*\\r?\\n\\s*)?${piece})+`, 'gi');
  let m;
  while ((m = re.exec(src))) {
    const run = m[0];
    if (!/Chr/i.test(run)) continue;
    const parts = run.match(new RegExp(piece, 'gi')) || [];
    let s = '', ok = true, chrCount = 0;
    for (const part of parts) {
      if (part.startsWith('"')) s += part.slice(1, -1).replace(/""/g, '"');
      else {
        const inner = part.replace(/^Chr[WB]?\$?\s*\(/i, '').replace(/\)\s*$/, '');
        const v = evalNum(inner);
        if (v == null || v < 0 || v > 0xFFFF) { ok = false; break; }
        s += String.fromCharCode(v); chrCount++;
      }
    }
    if (ok && chrCount >= 2 && s.length >= 3) out.push({ kind: 'Chr() concatenation', encoded: run, decoded: s });
  }
  // single Chr(n) calls are not decoded on their own (too noisy)
  return out;
}

export function decodeStrings(src) {
  const out = [];
  const lits = [];
  const litRe = /"((?:[^"\r\n]|"")*)"/g;
  let m;
  while ((m = litRe.exec(src))) lits.push(m[1].replace(/""/g, '"'));
  const seen = new Set();
  const add = (kind, encoded, decoded) => {
    const key = kind + '\0' + encoded;
    if (seen.has(key)) return;
    seen.add(key);
    out.push({ kind, encoded, decoded });
  };
  for (const s of lits) {
    if (/^(?:[0-9A-Fa-f]{2}){4,}$/.test(s)) {
      let d = '';
      for (let i = 0; i < s.length; i += 2) d += String.fromCharCode(parseInt(s.substr(i, 2), 16));
      if (printableRatio(d) >= 0.9) add('Hex string', s, d);
    }
    if (s.length >= 16 && s.length % 4 === 0 && /^[A-Za-z0-9+/]+={0,2}$/.test(s) && !/^[0-9A-Fa-f]+$/.test(s)) {
      const d = b64decode(s);
      if (d) {
        // UTF-16LE (PowerShell -EncodedCommand) or plain text
        let txt = null;
        if (d.length >= 4 && d.length % 2 === 0 && /^(?:[\x20-\x7e\t\r\n]\x00)+$/.test(d)) { txt = ''; for (let i = 0; i < d.length; i += 2) txt += d[i]; }
        else if (printableRatio(d) >= 0.9) txt = d;
        if (txt) add('Base64 string', s, txt);
      }
    }
  }
  const rev = /StrReverse\s*\(\s*"((?:[^"\r\n]|"")*)"\s*\)/gi;
  while ((m = rev.exec(src))) { const s = m[1].replace(/""/g, '"'); add('StrReverse', s, [...s].reverse().join('')); }
  for (const r of decodeChrRuns(src)) add(r.kind, r.encoded, r.decoded);
  return out;
}

// ---------------------------------------------------------------------------
// Module kind, procedures, comments
// ---------------------------------------------------------------------------
const FORM_BASE = /Attribute\s+VB_Base\s*=\s*"0\{[0-9A-F-]+\}\{[0-9A-F-]+\}"/i;
const DOC_BASE = /Attribute\s+VB_Base\s*=\s*"(?:1Normal\.ThisDocument|0\{0002081[89]-0000-0000-C000-000000000046\}|0\{00020820-0000-0000-C000-000000000046\}|0\{00020906-0000-0000-C000-000000000046\}|0\{91493441-5A91-11CF-8700-00AA0060263B\})"/i;
function moduleKind(mod) {
  if (mod.kind) return mod.kind;
  const src = mod.source || '';
  if (FORM_BASE.test(src)) return 'form';
  if (DOC_BASE.test(src)) return 'document';
  if (/^\s*(Private\s+|Public\s+)?Sub\s+UserForm_\w+/im.test(src)) return 'form';
  if (/Attribute\s+VB_Base\s*=/.test(src)) return 'class';
  return 'standard';
}

/** Remove comments (apostrophe or Rem) outside string literals. */
function stripComments(code) {
  const out = [];
  for (const line of code.split('\n')) {
    let inStr = false, cut = -1;
    for (let i = 0; i < line.length; i++) {
      const c = line[i];
      if (c === '"') inStr = !inStr;
      else if (!inStr && c === "'") { cut = i; break; }
    }
    let l = cut >= 0 ? line.slice(0, cut) : line;
    if (/^\s*Rem(\s|$)/i.test(l)) l = '';
    out.push(l);
  }
  return out.join('\n');
}

/** Procedures defined in the code: [{ name, body, empty }]. */
function procedures(code) {
  const out = [];
  const re = /^[ \t]*(?:(?:Private|Public|Friend|Static)\s+)*(Sub|Function)\s+([A-Za-z_][\w]*)\s*\(([^\n]*)$/gim;
  let m;
  while ((m = re.exec(code))) {
    const start = re.lastIndex;
    const endRe = new RegExp('^[ \\t]*End\\s+' + m[1] + '\\b', 'gim');
    endRe.lastIndex = start;
    const e = endRe.exec(code);
    const body = code.slice(start, e ? e.index : code.length);
    const stmts = body.split('\n').map((l) => l.trim()).filter((l) => l && !/^(Dim|Const|On\s+Error)\b/i.test(l));
    out.push({ name: m[2], body, empty: stmts.length === 0 });
  }
  return out;
}

/** Join "a" & "b" literal concatenations so object names split across literals are seen whole. */
function joinLiterals(code) {
  let prev;
  let s = code;
  do { prev = s; s = s.replace(/"([^"\n]*)"\s*[&+]\s*(?:_\s*\r?\n\s*)?"([^"\n]*)"/g, '"$1$2"'); } while (s !== prev);
  return s;
}

// ---------------------------------------------------------------------------
// Behaviours: real API / object usage
// ---------------------------------------------------------------------------
const INJECTION_APIS = /^(VirtualAlloc|VirtualAllocEx|VirtualProtect|VirtualProtectEx|RtlMoveMemory|RtlCopyMemory|WriteProcessMemory|CreateThread|CreateRemoteThread|QueueUserAPC|NtQueueApcThread|NtAllocateVirtualMemory|ZwAllocateVirtualMemory|NtWriteVirtualMemory|SetThreadContext|NtCreateThreadEx|CallWindowProc[AW]?|EnumSystemLanguageGroups[AW]?|EnumDateFormats\w*|EnumWindows|EnumChildWindows|SetTimer|CreateTimerQueueTimer|EnumUILanguages[AW]?|EnumSystemCodePages[AW]?|HeapCreate|HeapAlloc)$/i;
const EXEC_APIS = /^(ShellExecute\w*|WinExec|CreateProcess\w*|system|popen|execv\w*)$/i;
const DOWNLOAD_APIS = /^(URLDownloadToFile\w*|URLDownloadToCacheFile\w*|InternetOpen\w*|InternetReadFile|InternetConnect\w*|HttpOpenRequest\w*|HttpSendRequest\w*|WinHttp\w+)$/i;
const DROP_APIS = /^(URLDownloadToFile\w*|CreateFile[AW]?|WriteFile|CopyFile\w*|MoveFile\w*)$/i;
const REGWRITE_APIS = /^(RegSetValue\w*|RegCreateKey\w*|RegDeleteKey\w*|RegDeleteValue\w*)$/i;

const BEHAVIOURS = [
  ['execution', 'Process execution', [
    [/(?<![.\w])Shell\s*\(\s*[^)]/i, 'Shell() function'],
    [/^\s*(?:Call\s+)?Shell\s+[^\s=]/im, 'Shell statement'],
    [/CreateObject\s*\(\s*"WScript\.Shell(?:\.1)?"\s*\)/i, 'CreateObject("WScript.Shell")'],
    [/GetObject\s*\(\s*"new:72C24DD5-D70A-438B-8A42-98424B88AFB8"\s*\)/i, 'WScript.Shell by CLSID'],
    [/CreateObject\s*\(\s*"Shell\.Application"\s*\)[\s\S]*\bShellExecute\b|\bShellExecute\b[\s\S]*CreateObject\s*\(\s*"Shell\.Application"\s*\)/i, 'Shell.Application.ShellExecute'],
    [/GetObject\s*\(\s*"new:13709620-C279-11CE-A49E-444553540000"\s*\)/i, 'Shell.Application by CLSID'],
    [/Win32_Process(?:Startup)?\b[\s\S]*\.Create\b|\.Create\b[\s\S]*Win32_Process\b/i, 'WMI Win32_Process.Create'],
    [/(?<![.\w])MacScript\s*\(/i, 'MacScript()'],
    [/(?<![.\w])AppleScriptTask\b/i, 'AppleScriptTask'],
    [XLM_IN_STRING, 'Excel 4.0 EXEC / CALL / REGISTER through ExecuteExcel4Macro or a formula'],
    [/CreateObject\s*\(\s*"MMC20\.Application"\s*\)|CreateObject\s*\(\s*"ShellBrowserWindow"\s*\)/i, 'COM object that runs commands'],
  ]],
  ['download', 'Download / network access', [
    [/CreateObject\s*\(\s*"(?:Msxml2\.XMLHTTP(?:\.\d\.0)?|Microsoft\.XMLHTTP|MSXML2\.ServerXMLHTTP(?:\.\d\.0)?|WinHttp\.WinHttpRequest(?:\.5\.1)?)"\s*\)/i, 'HTTP request object'],
    [/"[^"\n]*\b(?:Net\.WebClient|DownloadFile|DownloadString|DownloadData|Invoke-WebRequest|Start-BitsTransfer|bitsadmin\s+\/transfer|certutil[^"\n]*-urlcache)\b[^"\n]*"/i, 'download command in a string'],
    [/\.QueryTables\.Add\s*\(\s*(?:Connection\s*:=\s*)?"URL;/i, 'web query (QueryTables URL)'],
  ]],
  ['drop', 'File write / drop', [
    [/CreateObject\s*\(\s*"ADODB\.Stream"\s*\)[\s\S]*\.SaveToFile\b|\.SaveToFile\b[\s\S]*CreateObject\s*\(\s*"ADODB\.Stream"\s*\)/i, 'ADODB.Stream.SaveToFile'],
    [/^\s*Open\s+.+?\s+For\s+(?:Binary|Output|Append)\b[^\n]*\n[\s\S]*?^\s*(?:Put|Print|Write)\s*#/im, 'Open ... For Binary/Output with Put / Print # / Write #'],
    [/(?:Scripting\.FileSystemObject|FileSystemObject)[\s\S]*\.(?:CreateTextFile|CopyFile|MoveFile|CopyFolder)\b|\.(?:CreateTextFile|CopyFile|MoveFile)\b[\s\S]*Scripting\.FileSystemObject/i, 'FileSystemObject file creation / copy'],
    [/^\s*FileCopy\s+\S/im, 'FileCopy statement'],
  ]],
  ['wmi', 'WMI access', [
    [/GetObject\s*\(\s*"winmgmts:[^"]*"/i, 'GetObject("winmgmts:...")'],
    [/CreateObject\s*\(\s*"WbemScripting\.SWbemLocator"\s*\)/i, 'SWbemLocator'],
  ]],
  ['powershell', 'PowerShell or command interpreter in strings', [
    [/"[^"\n]*\b(?:powershell|pwsh)(?:\.exe)?\b[^"\n]*"/i, 'PowerShell command line'],
    [/"[^"\n]*\bcmd(?:\.exe)?\s+\/[ck]\b[^"\n]*"/i, 'cmd /c command line'],
    [/"[^"\n]*\b(?:mshta|rundll32|regsvr32|wscript|cscript)(?:\.exe)?\b[^"\n]*"/i, 'script host / LOLBin command line'],
  ]],
  ['selfmod', 'VBA project modification', [
    [/\.VBProject\b[\s\S]*\.(?:CodeModule|AddFromString|AddFromFile|InsertLines|DeleteLines|VBComponents\.(?:Add|Remove|Import))\b/i, 'writes to the VBA project'],
  ]],
  ['security', 'Macro security tampering', [
    [/"[^"\n]*\\(?:AccessVBOM|VBAWarnings|ProtectedView|DisableInternetFilesInPV|DisableAttachementsInPV|DisableUnsafeLocationsInPV)\b[^"\n]*"/i, 'Office security setting in a registry path'],
    [/\.AutomationSecurity\s*=\s*(?:1|msoAutomationSecurityLow)\b/i, 'AutomationSecurity lowered'],
  ]],
  ['registry', 'Registry write', [
    [/\.RegWrite\b/i, 'WScript.Shell.RegWrite'],
    [/StdRegProv[\s\S]*\.Set(?:String|DWORD|ExpandedString|Binary|MultiString)Value\b/i, 'WMI StdRegProv write'],
  ]],
];

function declares(code) {
  const out = [];
  const re = /^\s*(?:(?:Private|Public)\s+)?Declare\s+(?:PtrSafe\s+)?(?:Function|Sub)\s+(\w+)\s+Lib\s+"([^"]+)"(?:\s+Alias\s+"([^"]+)")?/gim;
  let m;
  while ((m = re.exec(code))) out.push({ name: m[1], lib: m[2], alias: m[3] || null, api: m[3] || m[1] });
  return out;
}

// ---------------------------------------------------------------------------
// Main triage
// ---------------------------------------------------------------------------
// Chr() arguments that legitimate code uses all the time (quote, tab, CR, LF ...)
const COMMON_CHR = new Set([0, 9, 10, 13, 32, 34, 39, 44, 59, 124]);

export function triageVba(modules) {
  const autoExecMap = new Map();
  const eventMap = new Map();
  const susp = new Map();
  const allText = [];
  const decoded = [];
  const behaviours = {};
  const declared = [];
  const obfuscation = { chrCalls: 0, chrCallsUncommon: 0, strReverse: 0, xor: 0, concatenations: 0, longStrings: 0, lineContinuations: 0 };
  const addBehaviour = (id, label, module, text) => {
    const b = behaviours[id] || (behaviours[id] = { label, evidence: [] });
    if (!b.evidence.some((e) => e.module === module && e.text === text)) b.evidence.push({ module, text });
  };
  for (const mod of modules) {
    const src = mod.source || '';
    const kind = moduleKind(mod);
    const code = src.replace(/^\s*Attribute\s+VB_.*$/gim, '');
    const live = stripComments(code);
    const joined = joinLiterals(live);
    allText.push(code);
    // auto-exec: lifecycle procedures that are defined here
    for (const pr of procedures(live)) {
      let hit = null;
      for (const [desc, kws] of AUTOEXEC) if (kws.some((k) => k.toLowerCase() === pr.name.toLowerCase())) { hit = { desc, kind: 'lifecycle' }; break; }
      if (!hit && ACTIVEX_AUTORUN.test(pr.name) && kind === 'document') hit = { desc: 'ActiveX control event that can fire when the document opens (control placed on the document)', kind: 'activex' };
      if (hit) {
        const k = pr.name.toLowerCase();
        const e = autoExecMap.get(k) || { keyword: pr.name, description: hit.desc, modules: [], kind: hit.kind, empty: true };
        if (!e.modules.includes(mod.name)) e.modules.push(mod.name);
        if (!pr.empty) e.empty = false;
        autoExecMap.set(k, e);
        continue;
      }
      if (EVENT_HANDLER.test(pr.name) || ACTIVEX_AUTORUN.test(pr.name)) {
        const k = pr.name.toLowerCase();
        const e = eventMap.get(k) || { keyword: pr.name, modules: [], kind: kind === 'form' ? 'UserForm / control event' : 'document or control event' };
        if (!e.modules.includes(mod.name)) e.modules.push(mod.name);
        eventMap.set(k, e);
      }
    }
    // keyword table (reference compatible); ambiguous words need context
    for (const { group, desc, kw, re } of KW_INDEX) {
      re.lastIndex = 0;
      const n = (live.match(re) || []).length;
      if (!n) continue;
      const ctx = AMBIGUOUS[kw.toLowerCase()];
      const grp = ctx && !ctx.test(joined) ? AMBIGUOUS_GROUP : group;
      const key = grp + '\0' + kw.toLowerCase();
      const e = susp.get(key) || { group: grp, keyword: kw, description: grp === AMBIGUOUS_GROUP ? desc + ' (no supporting code found, so not counted)' : desc, count: 0, modules: [] };
      e.count += n;
      if (!e.modules.includes(mod.name)) e.modules.push(mod.name);
      susp.set(key, e);
    }
    for (const [group, desc, re, label] of REGEX_GROUPS) {
      const g = new RegExp(re.source, re.flags);
      const ms = live.match(g) || [];
      if (!ms.length) continue;
      if (group === 'Win32 API declarations' && !/libc\.dylib/i.test(live)) continue;
      const kw = label || uniq(ms).join(', ');
      const key = group + '\0' + kw.toLowerCase();
      const e = susp.get(key) || { group, keyword: kw, description: desc, count: 0, modules: [] };
      e.count += ms.length;
      if (!e.modules.includes(mod.name)) e.modules.push(mod.name);
      susp.set(key, e);
    }
    // behaviours
    for (const [id, label, pats] of BEHAVIOURS) {
      for (const [re, what] of pats) {
        const m = re.exec(joined);
        if (m) addBehaviour(id, label, mod.name, what + ': ' + m[0].replace(/\s+/g, ' ').trim().slice(0, 160));
      }
    }
    for (const d of declares(live)) {
      declared.push({ ...d, module: mod.name });
      const api = d.api.replace(/^_/, '');
      const sysLib = /^(?:.*[\\/])?(kernel32|kernelbase|ntdll|user32|advapi32|shell32|urlmon|wininet|winhttp|ws2_32|msvcrt|libc|libsystem\.b)(\.dll|\.dylib)?$/i.test(d.lib);
      const tag = `Declare ${d.name} Lib "${d.lib}"${d.alias ? ' Alias "' + d.alias + '"' : ''}`;
      if (EXEC_APIS.test(api)) addBehaviour('execution', 'Process execution', mod.name, 'declared API: ' + tag);
      if (DOWNLOAD_APIS.test(api)) addBehaviour('download', 'Download / network access', mod.name, 'declared API: ' + tag);
      if (DROP_APIS.test(api)) addBehaviour('drop', 'File write / drop', mod.name, 'declared API: ' + tag);
      if (REGWRITE_APIS.test(api)) addBehaviour('registry', 'Registry write', mod.name, 'declared API: ' + tag);
      if (INJECTION_APIS.test(api) && sysLib) addBehaviour('injection', 'In-memory code execution (memory / callback APIs)', mod.name, 'declared API: ' + tag);
    }
    // obfuscation metrics
    const chrRe = /(?<![\w])Chr[WB]?\$?\s*\(\s*([^()]*?)\s*\)/gi;
    let cm;
    while ((cm = chrRe.exec(live))) {
      obfuscation.chrCalls++;
      const v = evalNum(cm[1]);
      if (!(v != null && COMMON_CHR.has(v)) && !/^vb\w+$/i.test(cm[1])) obfuscation.chrCallsUncommon++;
    }
    obfuscation.strReverse += (live.match(/(?<![\w])StrReverse\s*\(/gi) || []).length;
    obfuscation.xor += (live.match(/(?<![\w])Xor(?![\w])/gi) || []).length;
    obfuscation.concatenations += (live.match(/"\s*&\s*"/g) || []).length;
    obfuscation.longStrings += (live.match(/"[^"\r\n]{200,}"/g) || []).length;
    obfuscation.lineContinuations += (live.match(/ _\r?\n/g) || []).length;
    if (/\x08/.test(src)) {
      const key = 'Obfuscation\0backspace';
      susp.set(key, { group: 'Obfuscation', keyword: '\\b (backspace)', description: 'May use backspace characters to hide code when printed on a console', count: (src.match(/\x08/g) || []).length, modules: [mod.name] });
    }
    for (const d of decodeStrings(code)) decoded.push({ ...d, module: mod.name });
  }
  // decoded strings can reveal commands and object names hidden by obfuscation
  for (const d of decoded) {
    const txt = '"' + d.decoded.replace(/"/g, '') + '"';
    for (const [id, label, pats] of BEHAVIOURS) {
      if (!['download', 'powershell', 'execution'].includes(id)) continue;
      for (const [re, what] of pats) { const m = re.exec(txt); if (m) addBehaviour(id, label, d.module, what + ' (decoded ' + d.kind + '): ' + d.decoded.slice(0, 160)); }
    }
  }
  // floods (common Chr() arguments such as quotes and line breaks excluded)
  const floods = [];
  if (obfuscation.chrCallsUncommon >= 20) floods.push(`${obfuscation.chrCallsUncommon} Chr()/ChrW() calls with uncommon arguments`);
  if (obfuscation.strReverse >= 5) floods.push(`${obfuscation.strReverse} StrReverse() calls`);
  if (obfuscation.xor >= 10) floods.push(`${obfuscation.xor} Xor operations`);
  if (obfuscation.concatenations >= 50) floods.push(`${obfuscation.concatenations} string concatenations`);
  if (obfuscation.longStrings) floods.push(`${obfuscation.longStrings} very long string literal(s)`);
  obfuscation.heavy = floods.length > 0;
  const suspicious = {};
  for (const e of susp.values()) (suspicious[e.group] = suspicious[e.group] || []).push(e);
  if (floods.length) (suspicious.Obfuscation = suspicious.Obfuscation || []).push({ group: 'Obfuscation', keyword: 'flood', description: 'Heavy string obfuscation: ' + floods.join(', '), count: floods.length, modules: modules.map((m) => m.name) });
  const text = allText.join('\n') + '\n' + decoded.map((d) => d.decoded).join('\n');
  const iocs = extractIocs(text);
  const autoExec = [...autoExecMap.values()];
  const eventHandlers = [...eventMap.values()];
  const verdict = makeVerdict(modules, autoExec, behaviours, iocs, obfuscation, floods);
  return { autoExec, eventHandlers, suspicious, behaviours, declares: declared, iocs, decoded, obfuscation, verdict };
}

const CORE = ['execution', 'download', 'drop', 'injection'];
const SECONDARY = ['wmi', 'powershell', 'selfmod', 'security', 'registry'];

function makeVerdict(modules, autoExec, behaviours, iocs, obfuscation, floods) {
  const reasons = [];
  const evidence = [];
  if (!modules.length) return { level: 'none', line: 'No VBA macros.', reasons, evidence };
  const hasCode = modules.some((m) => (m.source || '').replace(/^\s*Attribute\s+VB_.*$/gim, '').trim());
  const live = autoExec.filter((a) => !a.empty);
  const core = CORE.filter((k) => behaviours[k]);
  const secondary = SECONDARY.filter((k) => behaviours[k]);
  if (autoExec.length) reasons.push('auto-execution: ' + autoExec.map((a) => a.keyword + (a.empty ? ' (empty)' : '')).join(', '));
  for (const k of [...core, ...secondary]) {
    const b = behaviours[k];
    reasons.push(b.label.toLowerCase());
    evidence.push({ behaviour: b.label, items: b.evidence.map((e) => e.module + ': ' + e.text) });
  }
  if (floods.length) reasons.push('obfuscation: ' + floods.join(', '));
  if (iocs.urls.length || iocs.ips.length) reasons.push(`network IoCs (${iocs.urls.length} URL, ${iocs.ips.length} IP)`);
  const what = core.map((k) => behaviours[k].label.toLowerCase()).join(', ');
  let level, line;
  if (!hasCode) { level = 'low'; line = 'Macros present but the modules contain no code beyond attributes.'; }
  else if (live.length && core.length) { level = 'high'; line = `Macros run automatically on open (${live.map((a) => a.keyword).join(', ')}) and use ${what}.`; }
  else if (live.length && (secondary.length || obfuscation.heavy)) { level = 'medium'; line = `Macros run automatically on open (${live.map((a) => a.keyword).join(', ')}) and use ${[...secondary.map((k) => behaviours[k].label.toLowerCase()), ...(obfuscation.heavy ? ['heavy string obfuscation'] : [])].join(', ')}.`; }
  else if (core.some((k) => k !== 'drop')) { level = 'medium'; line = `Macros use ${what}; no automatic trigger was found (they run only when started by the user or another macro).`; }
  else if (live.length) { level = 'low'; line = `Macros run automatically (${live.map((a) => a.keyword).join(', ')}) but no execution, download, file-drop or in-memory code capability was found.`; }
  else if (secondary.length || core.length) { level = 'low'; line = `Macros use ${[...core, ...secondary].map((k) => behaviours[k].label.toLowerCase()).join(', ')}; no automatic trigger and no execution, download or in-memory code capability.`; }
  else { level = 'low'; line = 'Macros present; no automatic trigger and no execution, download or file-drop capability.'; }
  return { level, line, reasons, evidence };
}
