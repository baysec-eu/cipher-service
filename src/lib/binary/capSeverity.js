// Severity model for Windows capability findings (File analyzer summary bar).
//
// - Imports alone are never HIGH. A complete required sequence backed by imports is MEDIUM and
//   worded as a capability ("Imports the API set used for ..."); HIGH needs corroboration
//   (string evidence the runtime does not explain, or a packed file).
// - A runtime counts only when proven by the image structure (lib/runtimeProof.js: section
//   contents, CLR metadata, CRT startup layout), never by a lone string or overlay data.
// - Each runtime has an explicit, named baseline of imports it always brings (measured on
//   hello-world and std-heavy samples per toolchain). ONLY those names are set aside; a sequence
//   step counts when at least one of its evidence items is outside the baseline.
// - A runtime string (e.g. cmd.exe for Rust std::process) is set aside only when the rule has no
//   evidence outside the baseline; next to non-baseline process / socket imports it corroborates.
// - The INFO line lists exactly what was set aside so the analyst can audit it.

import { GO_WIN_RUNTIME_IMPORTS } from './capabilityTables.js';

const lc = (s) => String(s || '').toLowerCase().replace(/[aw]$/, '');

// Measured: rustc 1.8x std (hello world + reqwest-style downloader), x86_64-pc-windows-gnu/msvc.
const RUST_STD = [
  '__acrt_iob_func', '__c_specific_handler', '__daylight', '__p___argc', '__p___argv', '__p___wargv', '__p__commode', '__p__environ', '__p__fmode',
  '__p__wenviron', '__setusermatherr', '__stdio_common_vfprintf', '__stdio_common_vfwprintf', '__timezone', '__tzname', '_cexit',
  '_configure_narrow_argv', '_configure_wide_argv', '_crt_at_quick_exit', '_crt_atexit', '_exit', '_fpreset', '_initialize_narrow_environment',
  '_initialize_wide_environment', '_initterm', '_set_app_type', '_set_invalid_parameter_handler', '_set_new_mode', '_tzset', 'abort', 'accept',
  'addvectoredexceptionhandler', 'bind', 'calloc', 'cancelio', 'closehandle', 'closesocket', 'comparestringordinal', 'connect', 'copyfileex',
  'createdirectory', 'createevent', 'createfile', 'createfilemapping', 'createhardlink', 'createpipe', 'createprocess', 'createsymboliclink',
  'createthread', 'createtoolhelp32snapshot', 'createwaitabletimerex', 'deletecriticalsection', 'deletefile', 'deleteprocthreadattributelist',
  'deviceiocontrol', 'duplicatehandle', 'entercriticalsection', 'exit', 'exitprocess', 'findclose', 'findfirstfileex', 'findnextfile',
  'flushfilebuffers', 'formatmessage', 'free', 'freeaddrinfo', 'freeenvironmentstrings', 'fwrite', 'getaddrinfo', 'getcommandline', 'getconsolemode',
  'getconsoleoutputcp', 'getcurrentdirectory', 'getcurrentprocess', 'getcurrentprocessid', 'getcurrentthread', 'getcurrentthreadid',
  'getenvironmentstrings', 'getenvironmentvariable', 'getexitcodeprocess', 'getfileattributes', 'getfileinformationbyhandle',
  'getfileinformationbyhandleex', 'getfilesizeex', 'getfiletype', 'getfinalpathnamebyhandle', 'getfullpathname', 'gethostname', 'getlasterror',
  'getmodulefilename', 'getmodulehandle', 'getoverlappedresult', 'getpeername', 'getprocaddress', 'getprocessheap', 'getprocessid', 'getsockname',
  'getsockopt', 'getstdhandle', 'getsystemdirectory', 'getsysteminfo', 'getsystemtimepreciseasfiletime', 'gettemppath', 'getuserprofiledirectory',
  'getwindowsdirectory', 'heapalloc', 'heapfree', 'heaprealloc', 'initializecriticalsection', 'initializeprocthreadattributelist',
  'initoncebegininitialize', 'initoncecomplete', 'ioctlsocket', 'leavecriticalsection', 'listen', 'lockfileex', 'lstrlen', 'malloc', 'mapviewoffile',
  'memcmp', 'memcpy', 'memmove', 'memset', 'module32first', 'module32next', 'movefileex', 'multibytetowidechar', 'ntcreatenamedpipefile',
  'ntopenfile', 'ntreadfile', 'ntwritefile', 'processprng', 'queryperformancecounter', 'queryperformancefrequency', 'raiseexception', 'readconsole',
  'readfile', 'readfileex', 'recv', 'recvfrom', 'removedirectory', 'rtlcapturecontext', 'rtllookupfunctionentry', 'rtlntstatustodoserror',
  'rtlunwindex', 'rtlvirtualunwind', 'select', 'send', 'sendto', 'setcurrentdirectory', 'setenvironmentvariable', 'setfileattributes',
  'setfileinformationbyhandle', 'setfilepointerex', 'setfiletime', 'sethandleinformation', 'setlasterror', 'setsockopt', 'setthreadstackguarantee',
  'setunhandledexceptionfilter', 'setwaitabletimer', 'shutdown', 'signal', 'sleep', 'sleepex', 'strlen', 'strncmp', 'switchtothread',
  'terminateprocess', 'tlsalloc', 'tlsfree', 'tlsgetvalue', 'tlssetvalue', 'unlockfile', 'unmapviewoffile', 'updateprocthreadattribute',
  'virtualprotect', 'virtualquery', 'waitformultipleobjects', 'waitforsingleobject', 'waitonaddress', 'wakebyaddressall', 'wakebyaddresssingle',
  'widechartomultibyte', 'writeconsole', 'writefileex', 'wsacleanup', 'wsaduplicatesocket', 'wsagetlasterror', 'wsarecv', 'wsasend', 'wsasocket',
  'wsastartup',
];
// Measured: Go 1.2x runtime (hello world + net/http client), windows/amd64.
// the imports every Go Windows program has (one list shared with the PE capabilities report)
const GO_RT = GO_WIN_RUNTIME_IMPORTS.map((n) => lc(n));
// Measured: MinGW-w64 CRT startup (imports common to four unrelated MinGW programs).
const MINGW_CRT = [
  '__acrt_iob_func', '__daylight', '__p___argc', '__p___argv', '__p___wargv', '__p__commode', '__p__environ', '__p__fmode', '__p__wenviron',
  '__setusermatherr', '__stdio_common_vfprintf', '__stdio_common_vfwprintf', '__timezone', '__tzname', '_cexit', '_configure_narrow_argv',
  '_configure_wide_argv', '_crt_at_quick_exit', '_crt_atexit', '_exit', '_initialize_narrow_environment', '_initialize_wide_environment',
  '_initterm', '_set_app_type', '_set_invalid_parameter_handler', '_set_new_mode', '_tzset', 'abort', 'calloc', 'deletecriticalsection',
  'entercriticalsection', 'exit', 'free', 'fwrite', 'getlasterror', 'initializecriticalsection', 'leavecriticalsection', 'malloc', 'memcpy',
  'setunhandledexceptionfilter', 'signal', 'sleep', 'strlen', 'strncmp', 'tlsgetvalue', 'virtualprotect', 'virtualquery',
];
// Visual C++ CRT startup and security cookie / exception setup.
const MSVC_CRT = ['isdebuggerpresent', 'virtualprotect', 'virtualquery', 'getprocaddress', 'loadlibraryex', 'getmodulehandle', 'getmodulehandleex', 'setunhandledexceptionfilter',
  'unhandledexceptionfilter', 'terminateprocess', 'getcurrentprocess', 'getcurrentprocessid', 'getcurrentthreadid', 'rtlcapturecontext', 'rtllookupfunctionentry', 'rtlvirtualunwind',
  'rtlunwindex', 'raiseexception', 'tlsalloc', 'tlsgetvalue', 'tlssetvalue', 'tlsfree', 'flsalloc', 'flsgetvalue', 'flssetvalue', 'flsfree', 'queryperformancecounter',
  'getsystemtimeasfiletime', 'initializeslisthead', 'isprocessorfeaturepresent', 'getlasterror', 'setlasterror', 'getstartupinfo', 'outputdebugstring', 'freelibrary',
  'entercriticalsection', 'leavecriticalsection', 'initializecriticalsectionandspincount', 'deletecriticalsection', 'getmodulefilename', 'heapalloc', 'heapfree', 'getprocessheap',
  'multibytetowidechar', 'widechartomultibyte', 'exitprocess', 'getcommandline', 'getenvironmentstrings', 'freeenvironmentstrings', 'getstdhandle', 'writefile', 'getfiletype',
  '_initterm', '_initterm_e', '_set_app_type', '__p__commode', '__p__fmode', '_configure_narrow_argv', '_initialize_narrow_environment', '_get_initial_narrow_environment',
  '__p___argc', '__p___argv', '_cexit', '_c_exit', '_exit', 'exit', '_crt_atexit', '_register_onexit_function', '_seh_filter_exe', '_set_new_mode', '_configthreadlocale',
  '__setusermatherr', '_controlfp_s', 'terminate', '_register_thread_local_exe_atexit_callback', '__std_type_info_destroy_list', '__c_specific_handler', 'memset', 'memcpy', 'memmove'];
const DOTNET_RT = ['_corexemain', '_cordllmain'];
const DELPHI_RT = [...MSVC_CRT, 'getkeyboardtype', 'getthreadlocale', 'getlocaleinfo', 'getversionex', 'regopenkeyex', 'regqueryvalueex', 'regclosekey', 'messagebox', 'loadstring',
  'charnext', 'sysallocstringlen', 'sysfreestring', 'sysreallocstringlen', 'variantclear', 'variantcopy'];

// Literals a runtime contains itself (only set aside when the rule has no non-baseline evidence).
const RUNTIME_STRINGS = { rust: ['cmd.exe'], go: ['cmd.exe'] };

// functions of the runtime itself (demangled names): a shell-string reference from anywhere else is user code
const RUNTIME_FN = /^<?(std|core|alloc)::|^_?(runtime|syscall|internal\/|os[./]|_rt0|__mingw|__security|_?_?crt)/i;
export const isRuntimeFunction = (name) => RUNTIME_FN.test(String(name || ''));

/** Runtime literals that fired in a capability rule of a runtime-proven image: the strings worth cross-referencing. */
export function shellNeedles(r) {
  const rt = identifyRuntime(r);
  const wc = r.winCaps && !r.winCaps.error ? r.winCaps : null;
  if (!rt || !wc || !RUNTIME_STRINGS[rt.id]) return [];
  const out = new Set();
  for (const c of wc.capabilities || []) for (const e of c.evidence || []) if (e.kind === 'string') for (const x of RUNTIME_STRINGS[rt.id]) if (String(e.name).toLowerCase().includes(x)) out.add(x);
  return [...out];
}

// shell literals the Rust standard library itself contains (batch-file handling, cmd.exe lookup): a reference
// that loads one of these from a function that also loads std panic-location records is the runtime's own
const STD_SHELL_LITERALS = [/^cmd\.exe \/e:ON \/v:OFF \/d \/c "/, /^(?:exe)?\\?cmd\.exe\\\\\.\\NUL/];
export const isStdShellLiteral = (t) => STD_SHELL_LITERALS.some((re) => re.test(String(t || '')));

/**
 * Summary of stringReferences results: needle -> { refs, user: [{ address, name }], unnamed, runtimeByEvidence }.
 * stdRefs (optional, Map address -> count of std panic-location records loaded by the referencing function,
 * or null when unknown) lets an unnamed reference count as runtime code when it loads a std shell literal.
 */
export function summarizeXrefs(res, stdRefs = null) {
  const out = {};
  for (const x of (res && res.results) || []) {
    const strText = new Map((x.strings || []).map((s) => [s.va, s.text]));
    const runtimeEvidence = (f) => isStdShellLiteral(strText.get(f.string)) && (!stdRefs || (stdRefs.get(f.address) || 0) > 0);
    // only a named function outside the runtime corroborates; unnamed (unwind-table) or unmapped code proves nothing
    const user = (x.refs || []).filter((f) => f.function && (f.function.display || f.function.name) && !isRuntimeFunction(f.function.display || f.function.name)).map((f) => ({ address: f.address, name: f.function.display || f.function.name }));
    // references from code no symbol table names: cannot be attributed to the program or the runtime
    const noName = (x.refs || []).filter((f) => !f.function || !(f.function.display || f.function.name));
    const unnamed = noName.filter((f) => !runtimeEvidence(f)).map((f) => f.address);
    out[String(x.needle).toLowerCase()] = { refs: (x.refs || []).length, user: user.slice(0, 20), unnamed: unnamed.slice(0, 20), unnamedCount: unnamed.length, runtimeByEvidence: noName.length - unnamed.length, truncated: !!x.truncated };
  }
  return out;
}

const BASELINES = {
  rust: new Set([...RUST_STD, ...MINGW_CRT, ...MSVC_CRT]),
  go: new Set(GO_RT),
  dotnet: new Set(DOTNET_RT),
  delphi: new Set(DELPHI_RT),
  mingw: new Set(MINGW_CRT),
  msvc: new Set(MSVC_CRT),
};

/** Runtime proven by the image structure ({ id, label, evidence }), or null. */
export function identifyRuntime(r) {
  const p = r.runtimeProof;
  return p && BASELINES[p.id] ? p : null;
}

const isImport = (e) => e.kind === 'import' || e.kind === 'delay-import' || e.kind === 'ordinal';

/** Required steps present / total for a sequence (optionally counting only steps with non-baseline evidence). */
export function requiredCompleteness(c, counts = null) {
  const req = (c.steps || []).filter((s) => s.required !== false);
  const present = req.filter((s) => s.present && (!counts || (s.evidence || []).some(counts)));
  return { present: present.length, total: req.length };
}

/**
 * Capability findings for the summary bar and the per-rule status shown in the Capabilities tab.
 * Sequences are matched on the full import set (completeness counts required steps only); the
 * runtime baseline changes only severity and wording:
 *   complete sequence, a required step evidenced by a non-baseline API -> MEDIUM (HIGH when corroborated)
 *   complete sequence evidenced only by baseline APIs                 -> INFO "explained by <runtime>"
 *   high-signal single capability: baseline APIs set aside; nothing left -> explained
 * @returns {{ findings, runtime, setAside: string[], explainedRules: string[], status: Object<string,'counted'|'explained'|'incomplete'|'none'> }}
 */
const xrefNote = (strings, xr) => {
  const hits = Object.entries(xr).filter(([k, v]) => v.user && v.user.length && strings.some((e) => String(e.name).toLowerCase().includes(k)));
  return hits.length ? `; ${hits.map(([k, v]) => `${k} used by ${v.user.slice(0, 3).map((u) => u.name).join(', ')}`).join('; ')}` : '';
};

export function capabilityFindings(r) {
  const wc = r.winCaps && !r.winCaps.error ? r.winCaps : null;
  const out = [];
  const status = {};
  if (!wc) return { findings: out, runtime: null, setAside: [], explainedRules: [], status };
  const rt = identifyRuntime(r);
  const base = rt ? BASELINES[rt.id] : new Set();
  const rtStrings = rt && RUNTIME_STRINGS[rt.id] ? RUNTIME_STRINGS[rt.id] : [];
  const packed = !!(r.detection && (r.detection.findings || []).some((f) => f.kind === 'packer'));
  const setAside = new Set();
  const explainedRules = [];
  const inBase = (e) => isImport(e) && base.has(lc(e.name));
  // an explained rule that rests on a runtime shell literal is only as good as the evidence that the
  // runtime, not the program, uses it: without named referencing functions it stays unverified
  const unverified = {};
  const risk = {}; // rule id -> the one risk level shown everywhere (findings list, Capabilities tab, PE capabilities report)
  const noteUnverified = (c) => {
    const xrAll = r.shellXrefs || {};
    for (const x of rtStrings) {
      if (!(c.evidence || []).some((e) => e.kind === 'string' && String(e.name).toLowerCase().includes(x))) continue;
      const v = xrAll[x];
      if (r.xrefStatus && r.xrefStatus !== 'ok') { unverified[c.id] = { capability: c.capability, needle: x, reason: 'not-computed', addresses: [] }; return; }
      if (v && !v.user.length && (v.unnamedCount || 0) > 0) { unverified[c.id] = { capability: c.capability, needle: x, reason: 'stripped', addresses: v.unnamed || [] }; return; }
    }
  };
  for (const c of wc.capabilities || []) {
    const ev = c.evidence || [];
    const nonBaseImports = ev.filter((e) => isImport(e) && !inBase(e));
    // a runtime literal is set aside only when nothing outside the baseline backs the rule
    // (or when a code reference from a function outside the runtime proves the program uses it itself)
    const xr = r.shellXrefs || {};
    const userRef = (e) => rtStrings.some((x) => String(e.name).toLowerCase().includes(x) && xr[x] && xr[x].user && xr[x].user.length);
    const counts = (e) => !inBase(e) && !(e.kind === 'string' && !nonBaseImports.length && !userRef(e) && rtStrings.some((x) => String(e.name).toLowerCase().includes(x)));
    const counted = ev.filter(counts);
    const strings = counted.filter((e) => !isImport(e));
    const corroborated = strings.length > 0 || packed;
    const names = [...new Set(ev.map((e) => e.name))].join(', ');
    const tech = c.technique ? ` - ${c.technique.id}` : '';
    if (c.kind === 'sequence') {
      const q = requiredCompleteness(c); // full import set: a baseline API still completes a step
      if (!q.total || q.present < q.total) { status[c.id] = 'incomplete'; continue; }
      const req = (c.steps || []).filter((st) => st.required !== false);
      const anyNonBase = req.some((st) => (st.evidence || []).some(counts));
      if (rt && !anyNonBase) {
        status[c.id] = 'explained';
        explainedRules.push(c.capability);
        noteUnverified(c);
        for (const e of ev) if (!counts(e)) setAside.add(String(e.name));
        continue;
      }
      status[c.id] = 'counted';
      risk[c.id] = corroborated ? 'high' : 'medium';
      const what = String(c.capability).replace(/^./, (x) => x.toLowerCase());
      out.push({
        severity: corroborated ? 'high' : 'medium',
        title: corroborated ? `${c.capability} (${q.present}/${q.total} required steps)` : `Imports the API set used for ${what} (${q.present}/${q.total} required steps)`,
        detail: `${names}${tech}${corroborated ? (packed ? '; the file is packed' : `; also referenced as text: ${strings.map((e) => e.name).join(', ')}`) : ''}${xrefNote(strings, xr)}`,
        tab: 'caps',
      });
    } else {
      for (const e of ev) if (!counts(e)) setAside.add(String(e.name));
      if (rt && ev.length && !counted.length) { status[c.id] = 'explained'; if (c.signal === 'high') explainedRules.push(c.capability); noteUnverified(c); continue; }
      status[c.id] = 'counted';
      if (c.signal === 'high') risk[c.id] = corroborated ? 'medium' : 'low';
      if (c.signal === 'high') out.push({ severity: corroborated ? 'medium' : 'low', title: corroborated ? c.capability : `Imports the API set for ${String(c.capability).replace(/^./, (x) => x.toLowerCase())}`, detail: `${[...new Set(counted.map((e) => e.name))].join(', ')}${tech}`, tab: 'caps' });
    }
  }
  const list = [...setAside].sort();
  if (rt && (list.length || explainedRules.length)) {
    out.push({
      severity: 'info',
      title: `Explained by ${rt.label}: ${explainedRules.length} rule(s), ${list.length} import(s) not counted`,
      detail: `Runtime proven by: ${rt.evidence}.${explainedRules.length ? ` Rules: ${explainedRules.join('; ')}.` : ''}${list.length ? ` Imports set aside: ${list.join(', ')}.` : ''}`,
      tab: 'caps',
    });
  }
  for (const [id, u] of Object.entries(unverified)) {
    out.push({ severity: 'info', unverified: true, reason: u.reason, addresses: u.addresses, ruleId: id, title: `${u.capability}: explained by ${rt.label}, unverified`, detail: unverifiedText(u), tab: 'caps' });
  }
  for (const [id, st] of Object.entries(status)) if (st === 'explained') risk[id] = 'info';
  return { findings: out, runtime: rt, setAside: list, explainedRules, status, unverified, risk };
}

const hexA = (a) => `0x${Number(a).toString(16)}`;
/** Wording shared by the findings bar, the Capabilities tab and the PE capabilities report. */
export function unverifiedText(u) {
  const why = u.reason === 'not-computed' ? 'cross-references were not computed (time budget)' : 'symbols stripped';
  return `${why}: cannot tell whether the shell string is used by program code or by the runtime - review the Disassembly references${u.addresses && u.addresses.length ? `: ${u.addresses.map(hexA).join(', ')}` : ''}`;
}

/** TLS callbacks from these runtimes are standard (thread-local destructors). */
export const RUNTIME_TLS = new Set(['rust', 'mingw', 'go', 'delphi']);
