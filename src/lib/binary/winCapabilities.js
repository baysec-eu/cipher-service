/**
 * Windows API capability tagging for PE files.
 *
 * WINDOWS_RULES holds two kinds of rules:
 *   group     fires when any listed API (or indicator string) is present.
 *             { id, kind: 'group', capability, category, technique, signal,
 *               apis: [names], strings: [indicator phrases], minStrings?, note }
 *   sequence  one finding for a multi-step behaviour (process injection
 *             variants and similar). Each step lists alternative APIs and/or
 *             indicator strings; the finding lists which steps are present and
 *             which are missing, with a confidence that depends on completeness.
 *             { id, kind: 'sequence', capability, category, technique, signal,
 *               steps: [{ role, any: [names], strings?: [phrases], required? }],
 *               minPresent?, note }
 *
 * API names are written in their base form (no A/W suffix) and must exist in the
 * WinAPI export dataset (checked by tests/winCapabilities.test.mjs). A name may
 * carry a module constraint, 'ws2_32|wsock32!connect', for generic names that
 * other libraries also export.
 *
 * Matching:
 *   - imports, delay-load imports and imports by ordinal (resolved through the
 *     cross-checked ordinal table used by peDeep.js) count as import evidence;
 *   - names are compared case-insensitively after removing an A/W (or _A/_W)
 *     suffix and an Ex suffix, and Zw is treated as the twin of Nt. The Ex suffix
 *     is kept for the Virtual* memory functions, where VirtualAllocEx (another
 *     process) and VirtualAlloc (own process) mean different things;
 *   - API names found only in strings must be whole identifier tokens and are
 *     weaker evidence (the name may be resolved at run time, or merely listed);
 *     short generic names (send, connect, ...) are never matched in strings;
 *   - indicator phrases (registry paths, command lines) are matched
 *     case-insensitively with identifier boundaries at word-character ends.
 *
 * `technique` is a MITRE ATT&CK technique only where the evidence maps to one
 * technique unambiguously; otherwise it is null and `note` explains why.
 * `benignRate` is the measured share (%) of ordinary native PE files on which
 * the rule fired (BENIGN_RATES), and `signal` is derived from it: 'high' under
 * 2 %, 'medium' 2 % to under 15 %, 'low' 15 % or more. In findings the signal is
 * further capped at 'medium' when no import supports it (string evidence only)
 * and when a behaviour sequence is incomplete. A complete sequence backed by
 * imports is 'high' (except rules with promoteWhenComplete: false, whose
 * complete chains are common in clean software). Finally the expert ceiling
 * `maxSignal` applies: the rule signal is the weaker of the rate-derived level
 * (`rateSignal`) and `maxSignal`, for ordinary functionality that is meaningful
 * only in combination.
 * `refs` (added at load time) links each API that has a MalAPI page.
 */

import { toBytes } from './binUtils.js';
import { parsePE } from './peParser.js';
import { proveRuntime, stdPanicRefsByFunction } from './runtimeProof.js';
import { capabilityFindings, shellNeedles, summarizeXrefs, unverifiedText } from './capSeverity.js';
import { peDelayImports, resolveOrdinal } from './peDeep.js';
import { asciiStrings, goEvidence, matchGoRules, goSummaryLines, GO_WIN_RUNTIME_IMPORTS, GO_STD_WIN_PROCS } from './capabilityTables.js';
import { trimEndSet } from '../util/trimEnd.js';

const T = (id, name) => ({ id, name });

// Building blocks shared by several sequences.
const REMOTE_ALLOC = ['VirtualAllocEx', 'VirtualAllocExNuma', 'VirtualAlloc2', 'NtAllocateVirtualMemory', 'NtAllocateVirtualMemoryEx'];
const REMOTE_WRITE = ['WriteProcessMemory', 'NtWriteVirtualMemory'];
const REMOTE_THREAD = ['CreateRemoteThread', 'NtCreateThreadEx', 'NtCreateThread', 'RtlCreateUserThread'];
const OPEN_PROCESS = ['OpenProcess', 'NtOpenProcess'];
const OPEN_THREAD = ['OpenThread', 'NtOpenThread'];
const QUEUE_APC = ['QueueUserAPC', 'QueueUserAPC2', 'NtQueueApcThread', 'NtQueueApcThreadEx', 'NtQueueApcThreadEx2'];
const CREATE_PROCESS = ['CreateProcess', 'CreateProcessAsUser', 'CreateProcessInternal', 'CreateProcessWithTokenW', 'CreateProcessWithLogonW', 'NtCreateUserProcess'];
const SET_CONTEXT = ['SetThreadContext', 'Wow64SetThreadContext', 'NtSetContextThread'];
const GET_CONTEXT = ['GetThreadContext', 'Wow64GetThreadContext', 'NtGetContextThread'];
const RESUME = ['ResumeThread', 'NtResumeThread', 'NtAlertResumeThread'];
const SUSPEND = ['SuspendThread', 'Wow64SuspendThread', 'NtSuspendThread'];
const UNMAP = ['NtUnmapViewOfSection', 'NtUnmapViewOfSectionEx'];
const CREATE_SECTION = ['NtCreateSection', 'NtCreateSectionEx'];
const MAP_SECTION = ['NtMapViewOfSection', 'NtMapViewOfSectionEx', 'MapViewOfFile3', 'MapViewOfFileNuma2'];
const PROTECT = ['VirtualProtect', 'VirtualProtectEx', 'NtProtectVirtualMemory'];

export const WINDOWS_RULES = [
  // ------------------------------------------------------------- injection sequences
  {
    id: 'inject_remote_thread', kind: 'sequence', category: 'injection', signal: 'high',
    capability: 'Process injection: allocate, write and start a thread in another process',
    technique: T('T1055', 'Process Injection'),
    steps: [
      { role: 'Open the target process', any: OPEN_PROCESS },
      { role: 'Allocate memory in the target', any: REMOTE_ALLOC, required: true },
      { role: 'Write code or a DLL path into the target', any: REMOTE_WRITE, required: true },
      { role: 'Start a thread in the target', any: REMOTE_THREAD, required: true }
    ],
    minPresent: 3,
    note: 'Classic remote-thread injection. Whether a DLL path (T1055.001) or code (T1055.002) is written cannot be told from imports, so only the parent technique is given. Without the open step the handle may come from CreateProcess.'
  },
  {
    id: 'inject_apc', kind: 'sequence', category: 'injection', signal: 'high',
    capability: 'Process injection: queue an APC to a thread of another process',
    technique: T('T1055.004', 'Process Injection: Asynchronous Procedure Call'),
    steps: [
      { role: 'Obtain a target thread', any: [...OPEN_THREAD, 'Thread32First', 'Thread32Next'] },
      { role: 'Allocate memory in the target', any: REMOTE_ALLOC },
      { role: 'Write the payload', any: REMOTE_WRITE, required: true },
      { role: 'Queue the APC', any: QUEUE_APC, required: true }
    ],
    minPresent: 3,
    note: 'QueueUserAPC alone is also used by ordinary programs on their own threads; the remote write makes the combination specific.'
  },
  {
    id: 'inject_early_bird_apc', kind: 'sequence', category: 'injection', signal: 'high',
    capability: 'Process injection: APC into a newly created suspended process ("early bird")',
    technique: T('T1055.004', 'Process Injection: Asynchronous Procedure Call'),
    steps: [
      { role: 'Create the process suspended', any: CREATE_PROCESS, required: true },
      { role: 'Allocate memory in it', any: REMOTE_ALLOC },
      { role: 'Write the payload', any: REMOTE_WRITE, required: true },
      { role: 'Queue the APC to its main thread', any: QUEUE_APC, required: true },
      { role: 'Resume the main thread', any: RESUME }
    ],
    minPresent: 4,
    note: 'The CREATE_SUSPENDED flag itself is not visible in the import table.'
  },
  {
    id: 'inject_thread_hijack', kind: 'sequence', category: 'injection', signal: 'high',
    capability: 'Process injection: thread execution hijacking',
    technique: T('T1055.003', 'Process Injection: Thread Execution Hijacking'),
    steps: [
      { role: 'Open the target thread', any: [...OPEN_THREAD, 'Thread32First', 'Thread32Next'] },
      { role: 'Suspend the thread', any: SUSPEND, required: true },
      { role: 'Read its register context', any: GET_CONTEXT },
      { role: 'Write code into the target process', any: REMOTE_WRITE, required: true },
      { role: 'Point the instruction pointer at the code', any: SET_CONTEXT, required: true },
      { role: 'Resume the thread', any: RESUME, required: true }
    ],
    minPresent: 5,
    note: 'Runtimes and debuggers suspend threads and read contexts for garbage collection or crash dumps; the remote write plus SetThreadContext is what makes the chain specific.'
  },
  {
    id: 'inject_process_hollowing', kind: 'sequence', category: 'injection', signal: 'high',
    capability: 'Process injection: process hollowing',
    technique: T('T1055.012', 'Process Injection: Process Hollowing'),
    steps: [
      { role: 'Create the host process suspended', any: CREATE_PROCESS, required: true },
      { role: 'Unmap the original image', any: UNMAP, required: true },
      { role: 'Allocate memory in the host', any: REMOTE_ALLOC },
      { role: 'Write the replacement image', any: REMOTE_WRITE, required: true },
      { role: 'Set the new entry point in the thread context', any: SET_CONTEXT },
      { role: 'Resume the main thread', any: RESUME }
    ],
    minPresent: 5,
    note: 'Some hollowing variants skip the unmap step and overwrite the image in place; those appear here only when the unmap API is present.'
  },
  {
    id: 'inject_section_mapping', kind: 'sequence', category: 'injection', signal: 'high',
    capability: 'Process injection: shared section mapped into another process',
    technique: T('T1055', 'Process Injection'),
    steps: [
      { role: 'Open the target process', any: OPEN_PROCESS },
      { role: 'Create a section', any: [...CREATE_SECTION, 'CreateFileMapping', 'CreateFileMapping2', 'CreateFileMappingNuma'] },
      { role: 'Map the section into the target', any: MAP_SECTION, required: true },
      { role: 'Execute the mapped code', any: [...REMOTE_THREAD, ...QUEUE_APC], required: true }
    ],
    minPresent: 3,
    note: 'No ATT&CK sub-technique covers section mapping on its own, so only the parent technique is given.'
  },
  {
    id: 'inject_atom_bombing', kind: 'sequence', category: 'injection', signal: 'high',
    capability: 'Process injection: atom table write plus APC (atom bombing)',
    technique: T('T1055', 'Process Injection'),
    steps: [
      { role: 'Store data in the global atom table', any: ['GlobalAddAtom', 'GlobalAddAtomEx'], required: true },
      { role: 'Have the target read it back', any: ['GlobalGetAtomName'], required: true },
      { role: 'Open the target thread', any: OPEN_THREAD },
      { role: 'Queue an APC to the target', any: QUEUE_APC, required: true }
    ],
    minPresent: 3,
    note: 'ATT&CK has no sub-technique for atom bombing; the parent technique is given.'
  },
  {
    id: 'inject_doppelganging', kind: 'sequence', category: 'injection', signal: 'high',
    capability: 'Process injection: process doppelganging (transacted file section)',
    technique: T('T1055.013', 'Process Injection: Process Doppelganging'),
    steps: [
      { role: 'Create an NTFS transaction', any: ['CreateTransaction', 'NtCreateTransaction'], required: true },
      { role: 'Open a file inside the transaction', any: ['CreateFileTransacted'], required: true },
      { role: 'Create an image section from it', any: CREATE_SECTION, required: true },
      { role: 'Roll the transaction back', any: ['RollbackTransaction', 'NtRollbackTransaction'] },
      { role: 'Create a process from the section', any: ['NtCreateProcessEx', 'NtCreateProcess'] },
      { role: 'Start its first thread', any: ['NtCreateThreadEx', 'NtCreateThread'] }
    ],
    minPresent: 4
  },
  {
    id: 'inject_process_from_section', kind: 'sequence', category: 'injection', signal: 'high',
    capability: 'Process created from a section object (ghosting / herpaderping family)',
    technique: T('T1055', 'Process Injection'),
    steps: [
      { role: 'Create an image section', any: CREATE_SECTION, required: true },
      { role: 'Create a process from the section', any: ['NtCreateProcessEx', 'NtCreateProcess'], required: true },
      { role: 'Build process parameters by hand', any: ['RtlCreateProcessParametersEx', 'RtlCreateProcessParameters'] },
      { role: 'Write the parameters into the new process', any: REMOTE_WRITE },
      { role: 'Start its first thread', any: ['NtCreateThreadEx', 'NtCreateThread'] }
    ],
    minPresent: 4,
    note: 'Ghosting, herpaderping and doppelganging all start a process from a section instead of a file path; which variant is used depends on file operations not visible in imports. ATT&CK maps only doppelganging (T1055.013) to a sub-technique.'
  },
  {
    id: 'inject_extra_window_memory', kind: 'sequence', category: 'injection', signal: 'high',
    capability: 'Process injection: window memory / window procedure overwrite',
    technique: T('T1055.011', 'Process Injection: Extra Window Memory Injection'),
    steps: [
      { role: 'Find a window of the target', any: ['FindWindow', 'FindWindowEx', 'EnumWindows', 'GetShellWindow'] },
      { role: 'Read window memory', any: ['GetWindowLong', 'GetWindowLongPtr', 'GetClassLong', 'GetClassLongPtr'] },
      { role: 'Write code into the target process', any: REMOTE_WRITE, required: true },
      { role: 'Overwrite window memory', any: ['SetWindowLong', 'SetWindowLongPtr', 'SetClassLong', 'SetClassLongPtr'], required: true },
      { role: 'Trigger the window procedure', any: ['SendNotifyMessage', 'PostMessage', 'SendMessage'] }
    ],
    minPresent: 4,
    note: 'GUI programs use every step except the remote write, which is required here.'
  },
  {
    id: 'inject_propagate', kind: 'sequence', category: 'injection', signal: 'high',
    capability: 'Process injection: window property (subclass header) overwrite',
    technique: T('T1055', 'Process Injection'),
    steps: [
      { role: 'Find a window of the target', any: ['FindWindow', 'FindWindowEx', 'EnumWindows', 'EnumChildWindows'] },
      { role: 'Read the window property', any: ['GetProp'] },
      { role: 'Write code and a fake subclass header into the target', any: REMOTE_WRITE, required: true },
      { role: 'Replace the window property', any: ['SetProp'], required: true },
      { role: 'Trigger the subclass procedure', any: ['PostMessage', 'SendMessage', 'SendNotifyMessage'] }
    ],
    minPresent: 4,
    note: 'Known as PROPagate. ATT&CK has no dedicated sub-technique; the parent is given.'
  },
  {
    id: 'shellcode_address_decoding', kind: 'sequence', category: 'injection', signal: 'high',
    capability: 'Shellcode staged as UUID / IP / MAC strings and run through a callback',
    technique: null,
    steps: [
      { role: 'Allocate memory', any: ['VirtualAlloc', 'HeapCreate', 'NtAllocateVirtualMemory', 'RtlCreateHeap'] },
      { role: 'Decode text into raw bytes', any: ['UuidFromString', 'RtlIpv4StringToAddress', 'RtlIpv4StringToAddressEx', 'RtlIpv6StringToAddress', 'RtlEthernetStringToAddress'], required: true },
      { role: 'Run the bytes through a callback', any: ['EnumSystemLocales', 'EnumSystemLocalesEx', 'EnumUILanguages', 'EnumDateFormats', 'EnumTimeFormats', 'EnumChildWindows', 'EnumDesktopWindows', 'EnumFonts', 'EnumFontFamilies', 'EnumDisplayMonitors', 'CertEnumSystemStore', 'CreateTimerQueueTimer', 'EnumResourceTypes', 'EnumWindows', 'CreateFiber', 'CreateThread'], required: true }
    ],
    minPresent: 3,
    note: 'Ordinary programs parse UUIDs and IP addresses too; the combination with executable allocation and a callback is what shellcode loaders use. The technique depends on how the payload got there.'
  },
  {
    id: 'ntdll_unhooking', kind: 'sequence', category: 'defense-evasion', signal: 'high',
    capability: 'Fresh copy of ntdll mapped from disk or KnownDlls (hook removal)',
    technique: null,
    steps: [
      { role: 'Reference a clean ntdll image', any: [], strings: ['\\KnownDlls\\ntdll.dll', '\\KnownDlls32\\ntdll.dll', 'System32\\ntdll.dll', 'SysWOW64\\ntdll.dll'], required: true },
      { role: 'Open it as a section or file mapping', any: ['NtOpenSection', 'CreateFileMapping', ...CREATE_SECTION, 'NtOpenFile'] },
      { role: 'Map the clean copy', any: ['MapViewOfFile', 'MapViewOfFileNuma2', 'MapViewOfFile3', 'NtMapViewOfSection'] },
      { role: 'Make the loaded ntdll text writable', any: PROTECT }
    ],
    minPresent: 3,
    note: 'Usually done to remove user-mode hooks placed by security products (often mapped to T1562.001, but the mapping depends on intent).'
  },
  {
    id: 'lsass_dump', kind: 'sequence', category: 'credential-access', signal: 'high',
    capability: 'LSASS process memory dump',
    technique: T('T1003.001', 'OS Credential Dumping: LSASS Memory'),
    steps: [
      { role: 'Name the LSASS process', any: [], strings: ['lsass.exe', 'lsass'], required: true },
      { role: 'Enable SeDebugPrivilege', any: ['AdjustTokenPrivileges', 'RtlAdjustPrivilege', 'NtAdjustPrivilegesToken'], strings: ['SeDebugPrivilege'] },
      { role: 'Open the process', any: [...OPEN_PROCESS, 'NtDuplicateObject', 'NtGetNextProcess'] },
      { role: 'Read or dump its memory', any: ['MiniDumpWriteDump', 'ReadProcessMemory', 'NtReadVirtualMemory', 'PssCaptureSnapshot'], required: true }
    ],
    minPresent: 3
  },
  {
    id: 'token_theft', kind: 'sequence', category: 'privilege', signal: 'high',
    capability: 'Token theft: duplicate another process token and act with it',
    technique: T('T1134', 'Access Token Manipulation'),
    steps: [
      { role: 'Open another process', any: OPEN_PROCESS },
      { role: 'Open its token', any: ['OpenProcessToken', 'NtOpenProcessToken', 'NtOpenProcessTokenEx'], required: true },
      { role: 'Duplicate the token', any: ['DuplicateToken', 'DuplicateTokenEx', 'NtDuplicateToken'], required: true },
      { role: 'Use the token', any: ['ImpersonateLoggedOnUser', 'SetThreadToken', 'CreateProcessWithTokenW', 'CreateProcessAsUser', 'NtSetInformationThread'], required: true }
    ],
    minPresent: 3,
    note: 'Impersonation (T1134.001) and creating a process with the token (T1134.002) are separate sub-techniques; the parent is given. Services that impersonate clients use the same calls.'
  },
  {
    id: 'ppid_spoofing', kind: 'sequence', category: 'defense-evasion', signal: 'high', maxSignal: 'medium',
    capability: 'Process creation with an explicit attribute list (parent PID spoofing / DLL blocking)',
    technique: null,
    steps: [
      { role: 'Open the intended parent process', any: OPEN_PROCESS, required: true },
      { role: 'Initialise an attribute list', any: ['InitializeProcThreadAttributeList'], required: true },
      { role: 'Set the parent-process or mitigation attribute', any: ['UpdateProcThreadAttribute'], required: true },
      { role: 'Create the process', any: CREATE_PROCESS, required: true }
    ],
    minPresent: 4,
    note: 'Browsers and terminals use attribute lists for handle inheritance and pseudo consoles. Parent PID spoofing (T1134.004) only applies when PROC_THREAD_ATTRIBUTE_PARENT_PROCESS is set, which imports cannot show.'
  },
  {
    id: 'sleep_obfuscation', kind: 'sequence', category: 'defense-evasion', signal: 'high',
    capability: 'Timer-driven memory encryption while sleeping (sleep obfuscation)',
    technique: null,
    steps: [
      { role: 'Queue timer callbacks', any: ['CreateTimerQueueTimer', 'RtlCreateTimer', 'NtSetTimer', 'SetWaitableTimer'] },
      { role: 'Capture / restore thread context through the callbacks', any: ['RtlCaptureContext', 'NtContinue'], required: true },
      { role: 'Encrypt own memory with the system RC4 routine', any: ['SystemFunction032', 'SystemFunction033'], required: true },
      { role: 'Flip memory protection', any: PROTECT }
    ],
    minPresent: 3,
    note: 'Pattern of in-memory sleep masking loaders. No single ATT&CK technique describes it.'
  },
  {
    id: 'keylogger_hook', kind: 'sequence', category: 'collection', signal: 'high',
    capability: 'Keystroke logging through a hook or key-state polling',
    technique: T('T1056.001', 'Input Capture: Keylogging'),
    steps: [
      { role: 'Install a hook or poll key states', any: ['SetWindowsHookEx', 'GetAsyncKeyState', 'GetKeyboardState', 'RegisterRawInputDevices'], required: true },
      { role: 'Translate virtual keys to characters', any: ['ToUnicode', 'ToUnicodeEx', 'ToAscii', 'ToAsciiEx', 'MapVirtualKey', 'MapVirtualKeyEx', 'GetKeyNameText', 'GetRawInputData'], required: true },
      { role: 'Record the active window', any: ['GetForegroundWindow', 'GetWindowText', 'GetWindowThreadProcessId'] },
      { role: 'Keep the hook chain alive', any: ['CallNextHookEx', 'GetMessage', 'PeekMessage'] }
    ],
    minPresent: 4,
    // high only with somewhere for the keys to go: a log of key labels or an
    // upload channel; otherwise the same imports are an ordinary keyboard hook
    // (remote-desktop agents, GUI toolkits, games, accessibility tools)
    highRequires: {
      role: 'Store or send the captured keys',
      any: ['FtpPutFile', 'InternetWriteFile', 'HttpSendRequestEx', 'WinHttpWriteData', 'ws2_32|wsock32!send', 'WSASend'],
      strings: ['[BACKSPACE]', '[ENTER]', '[SHIFT]', '[CTRL]', '[CAPSLOCK]', '[CAPS LOCK]', '[DELETE]', '[BACK]', 'keylog', 'keystrokes', 'Keystrokes']
    },
    cappedCapability: 'Keyboard hooks / key-state reading',
    cappedNote: 'Keyboard hook or key-state polling with key translation, but no key log or upload channel was found. Remote-desktop and virtualisation agents, GUI toolkits, games and accessibility tools show the same imports.',
    note: 'Text editors and games translate keys too; all four parts together plus a key log or upload channel are typical of keyloggers.'
  },
  {
    id: 'screen_capture_gdi', kind: 'sequence', category: 'collection', signal: 'low', promoteWhenComplete: false,
    capability: 'Screen capture through GDI',
    technique: T('T1113', 'Screen Capture'),
    steps: [
      { role: 'Get the desktop device context', any: ['GetDesktopWindow', 'GetWindowDC', 'GetDC', 'CreateDC'] },
      { role: 'Create a compatible bitmap', any: ['CreateCompatibleBitmap', 'CreateDIBSection'], required: true },
      { role: 'Copy screen pixels', any: ['BitBlt', 'StretchBlt', 'PrintWindow'], required: true },
      { role: 'Read or save the pixels', any: ['GetDIBits', 'GdipCreateBitmapFromHBITMAP', 'GdipSaveImageToFile', 'GdipSaveImageToStream'], required: true }
    ],
    minPresent: 4,
    note: 'Any GUI program that renders off-screen uses the same calls; treat as a capability, not as evidence of spying.'
  },
  {
    id: 'ransomware_pattern', kind: 'sequence', category: 'impact', signal: 'high',
    capability: 'Drive walk plus file encryption plus recovery inhibition',
    technique: T('T1486', 'Data Encrypted for Impact'),
    steps: [
      { role: 'Enumerate drives or shares', any: ['GetLogicalDrives', 'GetLogicalDriveStrings', 'FindFirstVolume', 'NetShareEnum', 'WNetOpenEnum'] },
      { role: 'Walk files', any: ['FindFirstFile', 'FindFirstFileEx', 'NtQueryDirectoryFile', 'FindNextFile'] },
      { role: 'Encrypt data', any: ['CryptEncrypt', 'BCryptEncrypt', 'CryptImportKey', 'BCryptImportKeyPair', 'SystemFunction032', 'CryptGenKey', 'BCryptGenerateSymmetricKey'], required: true },
      { role: 'Inhibit recovery', any: [], strings: ['delete shadows', 'shadowcopy delete', 'recoveryenabled no', 'ignoreallfailures', 'delete catalog', 'resize shadowstorage', 'Win32_ShadowCopy'], required: true }
    ],
    minPresent: 3,
    note: 'Backup tools combine drive walks and encryption, but rarely delete shadow copies; the recovery-inhibition step is required.'
  },
  {
    id: 'reverse_shell', kind: 'sequence', category: 'execution', signal: 'low', promoteWhenComplete: false,
    capability: 'Command shell bound to a network socket',
    technique: null,
    steps: [
      { role: 'Create an overlapped-capable socket', any: ['WSASocket'], required: true },
      { role: 'Connect or accept', any: ['ws2_32|wsock32!connect', 'WSAConnect', 'ws2_32|wsock32!accept', 'WSAAccept'] },
      { role: 'Start a process', any: CREATE_PROCESS, required: true },
      { role: 'Name the command interpreter', any: [], strings: ['cmd.exe', 'powershell.exe'], required: true }
    ],
    minPresent: 4,
    note: 'Passing the socket as the standard handles of cmd.exe is a common reverse shell. The Rust standard library (which runs .bat files through cmd.exe), remote tools and sandboxes show the same imports, so the pattern is low-signal. T1059.003 applies only if the shell is actually reached over the network.'
  },

  // ------------------------------------------------------------- persistence
  {
    id: 'persistence_run_key', kind: 'group', category: 'persistence', signal: 'high',
    capability: 'Persistence: registry Run / RunOnce key',
    technique: T('T1547.001', 'Boot or Logon Autostart Execution: Registry Run Keys / Startup Folder'),
    strings: ['CurrentVersion\\Run', 'CurrentVersion\\RunOnce', 'CurrentVersion\\RunServices', 'CurrentVersion\\RunOnceEx', 'Policies\\Explorer\\Run', 'CurrentVersion\\Explorer\\Shell Folders\\Startup'],
    note: 'Installers also register Run keys; the path proves only that the key is referenced.'
  },
  {
    id: 'persistence_startup_folder', kind: 'group', category: 'persistence', signal: 'high',
    capability: 'Persistence: Startup folder',
    technique: T('T1547.001', 'Boot or Logon Autostart Execution: Registry Run Keys / Startup Folder'),
    strings: ['Start Menu\\Programs\\Startup', 'Programs\\StartUp']
  },
  {
    id: 'persistence_winlogon', kind: 'group', category: 'persistence', signal: 'high',
    capability: 'Persistence: Winlogon helper values',
    technique: T('T1547.004', 'Boot or Logon Autostart Execution: Winlogon Helper DLL'),
    strings: ['Winlogon\\Userinit', 'Winlogon\\Shell', 'Winlogon\\Notify'],
    note: 'Only the full value paths are matched; reading the Winlogon key itself is common.'
  },
  {
    id: 'persistence_ifeo', kind: 'group', category: 'persistence', signal: 'high',
    capability: 'Persistence: Image File Execution Options debugger / silent process exit',
    technique: T('T1546.012', 'Event Triggered Execution: Image File Execution Options Injection'),
    strings: ['Image File Execution Options', 'SilentProcessExit']
  },
  {
    id: 'persistence_appinit', kind: 'group', category: 'persistence', signal: 'high',
    capability: 'Persistence: AppInit_DLLs',
    technique: T('T1546.010', 'Event Triggered Execution: AppInit DLLs'),
    strings: ['AppInit_DLLs', 'LoadAppInit_DLLs']
  },
  {
    id: 'persistence_accessibility', kind: 'group', category: 'persistence', signal: 'high',
    capability: 'Persistence: accessibility program replacement',
    technique: T('T1546.008', 'Event Triggered Execution: Accessibility Features'),
    strings: ['sethc.exe', 'utilman.exe', 'osk.exe', 'magnify.exe', 'narrator.exe', 'displayswitch.exe', 'atbroker.exe']
  },
  {
    id: 'persistence_service', kind: 'group', category: 'persistence', signal: 'high',
    capability: 'Persistence: create or reconfigure a Windows service',
    technique: T('T1543.003', 'Create or Modify System Process: Windows Service'),
    apis: ['CreateService', 'ChangeServiceConfig', 'ChangeServiceConfig2'],
    strings: ['sc create', 'sc config', 'New-Service'],
    note: 'Service installers use the same calls.'
  },
  {
    id: 'persistence_scheduled_task', kind: 'group', category: 'persistence', signal: 'high',
    capability: 'Persistence: scheduled task',
    technique: T('T1053.005', 'Scheduled Task/Job: Scheduled Task'),
    strings: ['schtasks', 'schtasks.exe', 'Register-ScheduledTask', 'New-ScheduledTaskAction', '\\Microsoft\\Windows\\Task Scheduler'],
    note: 'Task creation through the Task Scheduler COM interface uses binary CLSIDs that are not visible as strings.'
  },
  {
    id: 'persistence_at_job', kind: 'group', category: 'persistence', signal: 'high',
    capability: 'Persistence: legacy AT job',
    technique: T('T1053.002', 'Scheduled Task/Job: At'),
    apis: ['NetScheduleJobAdd', 'NetScheduleJobEnum', 'NetScheduleJobDel']
  },
  {
    id: 'persistence_wmi_subscription', kind: 'group', category: 'persistence', signal: 'high',
    capability: 'Persistence: WMI event subscription',
    technique: T('T1546.003', 'Event Triggered Execution: Windows Management Instrumentation Event Subscription'),
    strings: ['__EventFilter', 'CommandLineEventConsumer', 'ActiveScriptEventConsumer', '__FilterToConsumerBinding']
  },
  {
    id: 'persistence_lsa_packages', kind: 'group', category: 'persistence', signal: 'high',
    capability: 'Persistence: LSA authentication / security / notification packages',
    technique: null,
    strings: ['Control\\Lsa\\Authentication Packages', 'Control\\Lsa\\Security Packages', 'Control\\Lsa\\Notification Packages', 'Lsa\\OSConfig'],
    note: 'Authentication packages (T1547.002), security support providers (T1547.005) and password filters (T1556.002) use neighbouring values of the same key.'
  },
  {
    id: 'persistence_com_hijack', kind: 'group', category: 'persistence', signal: 'low',
    capability: 'COM class registration (possible COM hijacking)',
    technique: null,
    strings: ['Software\\Classes\\CLSID', 'TreatAs', 'InprocServer32'],
    note: 'Every self-registering COM server writes these keys. COM hijacking (T1546.015) needs a per-user override of an existing class, which strings cannot show.'
  },
  {
    id: 'account_creation', kind: 'group', category: 'persistence', signal: 'high',
    capability: 'Local account creation / group membership change',
    technique: T('T1136.001', 'Create Account: Local Account'),
    apis: ['NetUserAdd', 'NetLocalGroupAddMembers', 'NetGroupAddUser'],
    strings: ['net user /add', 'net localgroup administrators']
  },

  // ------------------------------------------------------------- anti-analysis
  {
    id: 'anti_debug', kind: 'group', category: 'anti-analysis', signal: 'high',
    capability: 'Anti-debugging checks',
    technique: T('T1622', 'Debugger Evasion'),
    apis: ['CheckRemoteDebuggerPresent', 'NtSetInformationThread', 'NtQueryObject', 'NtSystemDebugControl', 'DbgUiRemoteBreakin', 'NtSetDebugFilterState', 'NtQueryDebugFilterState', 'NtYieldExecution', 'NtClose'],
    strings: ['ThreadHideFromDebugger', 'DebugObject', 'ProcessDebugPort', 'ProcessDebugFlags', 'ProcessDebugObjectHandle'],
    note: 'NtSetInformationThread with ThreadHideFromDebugger and NtQueryInformationProcess with ProcessDebugPort are the usual checks; some of these functions also have ordinary uses.'
  },
  {
    id: 'anti_debug_common', kind: 'group', category: 'anti-analysis', signal: 'low',
    capability: 'Debugger presence query / debug output',
    technique: null,
    apis: ['IsDebuggerPresent', 'OutputDebugString', 'NtQueryInformationProcess', 'DebugBreak'],
    note: 'The C runtime and most frameworks call IsDebuggerPresent and OutputDebugString; this is not evasion by itself (T1622 only if used to change behaviour).'
  },
  {
    id: 'anti_analysis_timing', kind: 'group', category: 'anti-analysis', signal: 'low',
    capability: 'Timing sources usable for sandbox / debugger timing checks',
    technique: null,
    apis: ['GetTickCount', 'GetTickCount64', 'QueryPerformanceCounter', 'timeGetTime', 'NtQuerySystemTime', 'NtDelayExecution', 'NtQueryPerformanceCounter'],
    note: 'Present in nearly every program. Time-based evasion (T1497.003) needs comparisons and long sleeps that imports cannot show.'
  },
  {
    id: 'anti_vm', kind: 'group', category: 'anti-analysis', signal: 'high',
    capability: 'Virtual machine / sandbox artefact checks',
    technique: T('T1497.001', 'Virtualization/Sandbox Evasion: System Checks'),
    strings: ['VBoxService.exe', 'VBoxTray.exe', 'VBoxGuest', 'VBoxMouse', 'VBoxSF', 'VBOX__', 'VirtualBox Guest Additions', 'vmtoolsd.exe', 'vmwaretray.exe', 'vmwareuser.exe', 'VMware Tools', 'vmhgfs', 'vmmouse', 'vmci.sys', 'prl_tools', 'xenservice.exe', 'qemu-ga', 'SbieDll.dll', 'cuckoomon', 'wine_get_unix_file_name', 'HARDWARE\\ACPI\\DSDT\\VBOX', 'avghookx.dll', 'snxhk.dll', 'dbghelp.dll\\', 'api_log.dll', 'dir_watch.dll', 'pstorec.dll'],
    note: 'Hypervisor driver and tool names. Software that integrates with virtual machines legitimately references the same names.'
  },
  {
    id: 'anti_analysis_tools', kind: 'group', category: 'anti-analysis', signal: 'high',
    capability: 'Analysis tool process / window names',
    technique: null,
    strings: ['ollydbg.exe', 'x64dbg.exe', 'x32dbg.exe', 'ida.exe', 'ida64.exe', 'idaq.exe', 'idaq64.exe', 'windbg.exe', 'ImmunityDebugger.exe', 'procmon.exe', 'procmon64.exe', 'procexp.exe', 'procexp64.exe', 'wireshark.exe', 'fiddler.exe', 'tcpview.exe', 'autoruns.exe', 'pestudio.exe', 'processhacker.exe', 'regmon.exe', 'filemon.exe', 'dumpcap.exe', 'HookExplorer.exe', 'ImportREC.exe', 'joeboxcontrol.exe', 'joeboxserver.exe'],
    minStrings: 2,
    note: 'Lists of debugger and monitoring tool names are checked to avoid analysis (T1622 or T1497); two or more names are required.'
  },

  // ------------------------------------------------------------- credential access
  {
    id: 'lsass_reference', kind: 'group', category: 'credential-access', signal: 'high',
    capability: 'Reference to the LSASS process',
    technique: null,
    strings: ['lsass.exe'],
    note: 'Security and system tools name LSASS too; see the lsass_dump sequence for the dumping pattern (T1003.001).'
  },
  {
    id: 'minidump', kind: 'group', category: 'credential-access', signal: 'low',
    capability: 'Process memory dump writing',
    technique: null,
    apis: ['MiniDumpWriteDump', 'PssCaptureSnapshot'],
    note: 'Crash reporters write minidumps of their own process; dumping LSASS with the same API is T1003.001.'
  },
  {
    id: 'sam_secrets', kind: 'group', category: 'credential-access', signal: 'high',
    capability: 'SAM / LSA secrets hive access',
    technique: null,
    apis: ['SamConnect', 'SamOpenDomain', 'SamOpenUser', 'SamQueryInformationUser', 'LsaRetrievePrivateData', 'SystemFunction025', 'SystemFunction027'],
    strings: ['SAM\\SAM\\Domains', 'SAM\\Domains\\Account', 'SECURITY\\Policy\\Secrets', 'Policy\\PolEKList', 'reg save hklm\\sam', 'reg save hklm\\security', 'reg save hklm\\system'],
    note: 'SAM database (T1003.002) and LSA secrets (T1003.004) use different hives; both are listed here.'
  },
  {
    id: 'dpapi', kind: 'group', category: 'credential-access', signal: 'low', maxSignal: 'medium',
    capability: 'DPAPI decryption',
    technique: null,
    apis: ['CryptUnprotectData', 'CryptUnprotectMemory', 'NCryptUnprotectSecret', 'CryptProtectData'],
    note: 'Applications decrypt their own DPAPI blobs routinely; credential stealers use the same call on browser key material (T1555.003).'
  },
  {
    id: 'credential_manager', kind: 'group', category: 'credential-access', signal: 'high',
    capability: 'Windows Credential Manager / Vault enumeration',
    technique: T('T1555.004', 'Credentials from Password Stores: Windows Credential Manager'),
    apis: ['CredEnumerate', 'CredReadDomainCredentials', 'VaultEnumerateVaults', 'VaultEnumerateItems', 'VaultOpenVault', 'VaultGetItem'],
    note: 'CredRead of the program\'s own entry is common and not matched; enumeration of all credentials or vault items is.'
  },
  {
    id: 'browser_credentials', kind: 'group', category: 'credential-access', signal: 'high',
    capability: 'Browser credential / cookie store paths',
    technique: T('T1555.003', 'Credentials from Password Stores: Credentials from Web Browsers'),
    strings: ['Login Data', 'logins.json', 'key4.db', 'key3.db', 'signons.sqlite', 'Web Data', 'encrypted_key', 'os_crypt', 'User Data\\Default'],
    minStrings: 2,
    note: 'Two or more browser credential artefacts are required.'
  },
  {
    id: 'credential_prompt', kind: 'group', category: 'credential-access', signal: 'low', maxSignal: 'low',
    capability: 'Credential prompt dialog',
    technique: null,
    apis: ['CredUIPromptForCredentials', 'CredUIPromptForWindowsCredentials'],
    note: 'Legitimate login prompts; a fake prompt would be T1056.002.'
  },
  {
    id: 'logon_sessions', kind: 'group', category: 'credential-access', signal: 'high', maxSignal: 'medium',
    capability: 'Logon session and authentication package access',
    technique: null,
    apis: ['LsaEnumerateLogonSessions', 'LsaGetLogonSessionData', 'LsaCallAuthenticationPackage', 'LsaConnectUntrusted', 'LsaRegisterLogonProcess'],
    note: 'Used for Kerberos ticket listing and extraction (T1558) and by legitimate session tools.'
  },

  // ------------------------------------------------------------- discovery
  {
    id: 'process_discovery', kind: 'group', category: 'discovery', signal: 'low',
    capability: 'Process enumeration',
    technique: T('T1057', 'Process Discovery'),
    apis: ['CreateToolhelp32Snapshot', 'Process32First', 'Process32Next', 'EnumProcesses', 'WTSEnumerateProcesses', 'NtGetNextProcess']
  },
  {
    id: 'module_thread_enum', kind: 'group', category: 'discovery', signal: 'low', maxSignal: 'medium',
    capability: 'Module / thread enumeration of processes',
    technique: null,
    apis: ['Module32First', 'Module32Next', 'Thread32First', 'Thread32Next', 'EnumProcessModules', 'EnumProcessModulesEx', 'GetModuleBaseName', 'GetModuleFileNameEx'],
    note: 'Used to find injection targets and by process managers and debuggers; part of process discovery (T1057) when aimed at other processes.'
  },
  {
    id: 'system_info_discovery', kind: 'group', category: 'discovery', signal: 'low',
    capability: 'System information queries',
    technique: T('T1082', 'System Information Discovery'),
    apis: ['GetComputerName', 'GetNativeSystemInfo', 'GetVersionEx', 'RtlGetVersion', 'GetSystemInfo', 'IsWow64Process', 'GlobalMemoryStatusEx', 'GetLogicalProcessorInformation', 'GetCurrentHwProfile', 'NtQuerySystemInformation', 'GetSystemFirmwareTable', 'EnumSystemFirmwareTables']
  },
  {
    id: 'user_discovery', kind: 'group', category: 'discovery', signal: 'low', maxSignal: 'medium',
    capability: 'Current user / session queries',
    technique: T('T1033', 'System Owner/User Discovery'),
    apis: ['GetUserName', 'GetUserNameEx', 'LookupAccountSid', 'WTSQuerySessionInformation', 'NetWkstaUserEnum', 'WTSEnumerateSessions']
  },
  {
    id: 'account_discovery', kind: 'group', category: 'discovery', signal: 'high', maxSignal: 'medium',
    capability: 'User / group account enumeration',
    technique: T('T1087', 'Account Discovery'),
    apis: ['NetUserEnum', 'NetGroupEnum', 'NetLocalGroupEnum', 'NetLocalGroupGetMembers', 'NetGroupGetUsers', 'NetUserGetGroups', 'NetQueryDisplayInformation'],
    note: 'Local (T1087.001) versus domain (T1087.002) depends on the server argument.'
  },
  {
    id: 'domain_discovery', kind: 'group', category: 'discovery', signal: 'high',
    capability: 'Domain controller / trust / remote host discovery',
    technique: null,
    apis: ['DsGetDcName', 'DsEnumerateDomainTrusts', 'NetServerEnum', 'NetGetDCName', 'NetGetAnyDCName', 'DsGetDcOpen', 'NetWkstaGetInfo'],
    note: 'Covers remote system discovery (T1018) and domain trust discovery (T1482).'
  },
  {
    id: 'network_config_discovery', kind: 'group', category: 'discovery', signal: 'low', maxSignal: 'medium',
    capability: 'Network configuration queries',
    technique: T('T1016', 'System Network Configuration Discovery'),
    apis: ['GetAdaptersInfo', 'GetAdaptersAddresses', 'GetIpNetTable', 'GetIfTable', 'GetIfTable2', 'GetNetworkParams', 'GetIpAddrTable', 'GetIpForwardTable', 'GetBestInterface']
  },
  {
    id: 'network_connections_discovery', kind: 'group', category: 'discovery', signal: 'high',
    capability: 'Active network connection listing',
    technique: T('T1049', 'System Network Connections Discovery'),
    apis: ['GetTcpTable', 'GetTcpTable2', 'GetExtendedTcpTable', 'GetUdpTable', 'GetExtendedUdpTable', 'GetTcp6Table', 'NetSessionEnum', 'NetConnectionEnum', 'NetUseEnum']
  },
  {
    id: 'share_discovery', kind: 'group', category: 'discovery', signal: 'high', maxSignal: 'medium',
    capability: 'Network share enumeration',
    technique: T('T1135', 'Network Share Discovery'),
    apis: ['NetShareEnum', 'NetShareGetInfo', 'NetShareCheck', 'WNetOpenEnum', 'WNetEnumResource']
  },
  {
    id: 'security_software_discovery', kind: 'group', category: 'discovery', signal: 'high',
    capability: 'Security product process / service names',
    technique: T('T1518.001', 'Software Discovery: Security Software Discovery'),
    strings: ['MsMpEng.exe', 'MsSense.exe', 'SenseCncProxy.exe', 'avp.exe', 'avpui.exe', 'ekrn.exe', 'egui.exe', 'bdagent.exe', 'vsserv.exe', 'avgnt.exe', 'avguard.exe', 'AvastSvc.exe', 'AVGSvc.exe', 'SentinelAgent.exe', 'CSFalconService.exe', 'CSFalconContainer.exe', 'cb.exe', 'RepMgr.exe', 'SophosHealth.exe', 'SavService.exe', 'mcshield.exe', 'mfemms.exe', 'ccSvcHst.exe', 'NortonSecurity.exe', 'xagt.exe', 'cylancesvc.exe', 'TmCCSF.exe', 'ntrtscan.exe', 'WRSA.exe', 'elastic-endpoint.exe'],
    minStrings: 2,
    note: 'Two or more security product names are required.'
  },
  {
    id: 'language_discovery', kind: 'group', category: 'discovery', signal: 'low',
    capability: 'System language / keyboard layout queries',
    technique: null,
    apis: ['GetUserDefaultUILanguage', 'GetSystemDefaultUILanguage', 'GetSystemDefaultLangID', 'GetUserDefaultLangID', 'GetKeyboardLayoutList', 'GetUserDefaultLCID', 'GetLocaleInfo'],
    note: 'Localisation code calls these; language checks used to skip victims are T1614.001.'
  },
  {
    id: 'file_discovery', kind: 'group', category: 'discovery', signal: 'low',
    capability: 'File system and drive enumeration',
    technique: T('T1083', 'File and Directory Discovery'),
    apis: ['FindFirstFile', 'FindNextFile', 'GetLogicalDrives', 'GetLogicalDriveStrings', 'GetDriveType', 'FindFirstVolume', 'NtQueryDirectoryFile', 'GetVolumeInformation']
  },
  {
    id: 'registry_query', kind: 'group', category: 'discovery', signal: 'low',
    capability: 'Registry reading / enumeration',
    technique: null,
    apis: ['RegQueryValueEx', 'RegEnumKey', 'RegEnumKeyEx', 'RegEnumValue', 'RegGetValue', 'RegQueryInfoKey', 'NtQueryValueKey', 'NtEnumerateKey'],
    note: 'Most Windows programs read the registry; Query Registry (T1012) only when used for reconnaissance.'
  },
  {
    id: 'window_discovery', kind: 'group', category: 'discovery', signal: 'low', maxSignal: 'medium',
    capability: 'Window enumeration / title reading',
    technique: T('T1010', 'Application Window Discovery'),
    apis: ['EnumWindows', 'GetWindowText', 'FindWindow', 'FindWindowEx', 'EnumDesktopWindows', 'GetForegroundWindow']
  },
  {
    id: 'cache_history_discovery', kind: 'group', category: 'discovery', signal: 'high', maxSignal: 'medium',
    capability: 'Browser URL cache enumeration',
    technique: T('T1217', 'Browser Information Discovery'),
    apis: ['FindFirstUrlCacheEntry', 'FindNextUrlCacheEntry', 'FindFirstUrlCacheEntryEx']
  },

  // ------------------------------------------------------------- lateral movement
  {
    id: 'smb_admin_shares', kind: 'group', category: 'lateral-movement', signal: 'high',
    capability: 'Administrative share access',
    technique: T('T1021.002', 'Remote Services: SMB/Windows Admin Shares'),
    strings: ['ADMIN$', 'C$\\', 'IPC$'],
    note: 'Network tools and installers that deploy to remote machines reference the same shares.'
  },
  {
    id: 'network_drive_connect', kind: 'group', category: 'lateral-movement', signal: 'low', maxSignal: 'medium',
    capability: 'Network resource connection',
    technique: null,
    apis: ['WNetAddConnection', 'WNetAddConnection2', 'WNetAddConnection3', 'NetUseAdd'],
    note: 'Mapping network drives is ordinary; combined with admin shares it is T1021.002.'
  },
  {
    id: 'service_control', kind: 'group', category: 'lateral-movement', signal: 'low', maxSignal: 'medium',
    capability: 'Service control manager access (local or remote)',
    technique: null,
    apis: ['OpenSCManager', 'OpenService', 'StartService', 'ControlService', 'ControlServiceEx', 'DeleteService', 'EnumServicesStatus', 'EnumServicesStatusEx'],
    note: 'OpenSCManager with a remote machine name is remote service execution (T1569.002 / T1021); the machine name is an argument and not visible here.'
  },
  {
    id: 'wmi_use', kind: 'group', category: 'execution', signal: 'high', maxSignal: 'medium',
    capability: 'WMI query / method use',
    technique: T('T1047', 'Windows Management Instrumentation'),
    strings: ['ROOT\\CIMV2', 'Win32_Process', 'Win32_ComputerSystem', 'Win32_OperatingSystem', 'Win32_BIOS', 'Win32_DiskDrive', 'Win32_ShadowCopy', 'SELECT * FROM Win32_', 'WbemScripting.SWbemLocator', 'winmgmts:'],
    note: 'Inventory and management software queries WMI as well.'
  },
  {
    id: 'winrm', kind: 'group', category: 'lateral-movement', signal: 'high', maxSignal: 'medium',
    capability: 'WinRM / WS-Management remote shell',
    technique: T('T1021.006', 'Remote Services: Windows Remote Management'),
    apis: ['WSManInitialize', 'WSManCreateSession', 'WSManCreateShell', 'WSManRunShellCommand', 'WSManReceiveShellOutput'],
    strings: ['winrs', 'Invoke-Command -ComputerName', 'Enter-PSSession']
  },
  {
    id: 'rdp_settings', kind: 'group', category: 'lateral-movement', signal: 'high',
    capability: 'Remote Desktop configuration / client use',
    technique: T('T1021.001', 'Remote Services: Remote Desktop Protocol'),
    strings: ['fDenyTSConnections', 'Terminal Server\\WinStations\\RDP-Tcp', 'mstsc.exe', 'fSingleSessionPerUser']
  },

  // ------------------------------------------------------------- network / C2
  {
    id: 'net_wininet', kind: 'group', category: 'network', signal: 'high', maxSignal: 'medium',
    capability: 'HTTP / FTP client (WinINet)',
    technique: null,
    apis: ['InternetOpen', 'InternetOpenUrl', 'InternetConnect', 'HttpOpenRequest', 'HttpSendRequest', 'HttpSendRequestEx', 'InternetReadFile', 'InternetReadFileEx', 'InternetWriteFile', 'HttpAddRequestHeaders', 'InternetSetOption', 'InternetCrackUrl', 'FtpPutFile', 'FtpGetFile', 'FtpOpenFile'],
    note: 'Web protocol C2 (T1071.001) and exfiltration over web services are possible uses; updaters and browsers use the same API.'
  },
  {
    id: 'net_winhttp', kind: 'group', category: 'network', signal: 'high',
    capability: 'HTTP client (WinHTTP)',
    technique: null,
    apis: ['WinHttpOpen', 'WinHttpConnect', 'WinHttpOpenRequest', 'WinHttpSendRequest', 'WinHttpReceiveResponse', 'WinHttpReadData', 'WinHttpWriteData', 'WinHttpGetIEProxyConfigForCurrentUser', 'WinHttpGetProxyForUrl'],
    note: 'Possible C2 channel (T1071.001); common in ordinary software too.'
  },
  {
    id: 'net_download', kind: 'group', category: 'network', signal: 'high',
    capability: 'Download a URL straight to a file or stream (URL moniker)',
    technique: T('T1105', 'Ingress Tool Transfer'),
    apis: ['URLDownloadToFile', 'URLDownloadToCacheFile', 'URLOpenBlockingStream', 'URLOpenStream', 'URLOpenPullStream'],
    strings: ['DownloadFile(', 'DownloadString(', 'Invoke-WebRequest', 'certutil -urlcache', 'bitsadmin /transfer'],
    note: 'Updaters download files the same way.'
  },
  {
    id: 'net_sockets', kind: 'group', category: 'network', signal: 'low',
    capability: 'Winsock sockets',
    technique: null,
    apis: ['WSAStartup', 'ws2_32|wsock32!socket', 'WSASocket', 'ws2_32|wsock32!connect', 'WSAConnect', 'ws2_32|wsock32!send', 'ws2_32|wsock32!recv', 'ws2_32|wsock32!sendto', 'ws2_32|wsock32!recvfrom', 'WSASend', 'WSARecv', 'ws2_32|wsock32!gethostbyname', 'ws2_32!getaddrinfo', 'GetAddrInfo', 'GetAddrInfoEx', 'WSAIoctl'],
    note: 'Raw socket use; any network-capable program shows it.'
  },
  {
    id: 'net_listener', kind: 'group', category: 'network', signal: 'low', maxSignal: 'medium',
    capability: 'Listening socket',
    technique: null,
    apis: ['ws2_32|wsock32!bind', 'ws2_32|wsock32!listen', 'ws2_32|wsock32!accept', 'WSAAccept', 'AcceptEx'],
    note: 'Servers and local IPC helpers listen; a bind shell would too.'
  },
  {
    id: 'net_dns', kind: 'group', category: 'network', signal: 'high',
    capability: 'Direct DNS queries',
    technique: null,
    apis: ['DnsQuery_A', 'DnsQuery_W', 'DnsQuery_UTF8', 'DnsQueryEx', 'DnsQueryRaw'],
    note: 'Explicit DNS record queries (for TXT / MX records) are used by DNS tunnelling C2 (T1071.004) and by mail and directory software.'
  },
  {
    id: 'net_icmp', kind: 'group', category: 'network', signal: 'high', maxSignal: 'medium',
    capability: 'ICMP echo',
    technique: null,
    apis: ['IcmpSendEcho', 'IcmpSendEcho2', 'Icmp6SendEcho2', 'IcmpCreateFile'],
    note: 'Ping functionality; also used for host discovery (T1018) and covert channels.'
  },
  {
    id: 'net_raw_pipe', kind: 'group', category: 'network', signal: 'low', maxSignal: 'medium',
    capability: 'Named pipe server',
    technique: null,
    apis: ['CreateNamedPipe', 'ConnectNamedPipe', 'ImpersonateNamedPipeClient'],
    note: 'Named pipes are local and SMB IPC; post-exploitation frameworks use them for peer-to-peer C2.'
  },
  {
    id: 'net_firewall', kind: 'group', category: 'defense-evasion', signal: 'high',
    capability: 'Firewall rule changes',
    technique: T('T1562.004', 'Impair Defenses: Disable or Modify System Firewall'),
    strings: ['netsh advfirewall', 'netsh firewall', 'FirewallPolicy\\StandardProfile', 'New-NetFirewallRule']
  },

  // ------------------------------------------------------------- crypto
  {
    id: 'crypto_capi', kind: 'group', category: 'crypto', signal: 'low', maxSignal: 'medium',
    capability: 'CryptoAPI encryption / hashing',
    technique: null,
    apis: ['CryptAcquireContext', 'CryptEncrypt', 'CryptDecrypt', 'CryptGenKey', 'CryptDeriveKey', 'CryptImportKey', 'CryptExportKey', 'CryptCreateHash', 'CryptHashData', 'CryptGenRandom', 'CryptSetKeyParam'],
    note: 'Encryption itself maps to no technique; ransomware (T1486) and encrypted channels (T1573) are possible uses.'
  },
  {
    id: 'crypto_cng', kind: 'group', category: 'crypto', signal: 'low', maxSignal: 'medium',
    capability: 'CNG (BCrypt) encryption',
    technique: null,
    apis: ['BCryptEncrypt', 'BCryptDecrypt', 'BCryptGenerateSymmetricKey', 'BCryptImportKeyPair', 'BCryptImportKey', 'BCryptGenerateKeyPair', 'BCryptOpenAlgorithmProvider', 'BCryptGenRandom', 'BCryptDeriveKeyPBKDF2'],
    note: 'Encryption itself maps to no technique; ransomware (T1486) and encrypted channels (T1573) are possible uses.'
  },
  {
    id: 'crypto_rc4_systemfunction', kind: 'group', category: 'crypto', signal: 'high',
    capability: 'Undocumented system RC4 / DES routines (SystemFunction0xx)',
    technique: null,
    apis: ['SystemFunction032', 'SystemFunction033', 'SystemFunction040', 'SystemFunction041'],
    note: 'Rarely imported by ordinary programs; loaders use SystemFunction032 to decrypt payloads with RC4.'
  },
  {
    id: 'crypto_encoding', kind: 'group', category: 'crypto', signal: 'low', maxSignal: 'low',
    capability: 'Base64 / hex encoding through CryptoAPI',
    technique: null,
    apis: ['CryptStringToBinary', 'CryptBinaryToString'],
    note: 'Encoding helpers; used for payload decoding (T1140) and for certificates alike.'
  },
  {
    id: 'crypto_efs', kind: 'group', category: 'impact', signal: 'high', maxSignal: 'medium',
    capability: 'EFS file encryption',
    technique: null,
    apis: ['EncryptFile', 'DecryptFile', 'FlushEfsCache', 'AddUsersToEncryptedFile'],
    note: 'EFS has been abused for ransomware (T1486) but is also a file manager feature.'
  },

  // ------------------------------------------------------------- collection
  {
    id: 'input_hooks', kind: 'group', category: 'collection', signal: 'low', maxSignal: 'medium',
    capability: 'Windows hooks / keyboard state',
    technique: null,
    apis: ['SetWindowsHookEx', 'GetAsyncKeyState', 'GetKeyboardState', 'RegisterRawInputDevices', 'GetRawInputData', 'SetWinEventHook', 'RegisterHotKey', 'AttachThreadInput', 'GetKeyState', 'CallNextHookEx', 'UnhookWindowsHookEx'],
    note: 'GUI frameworks and games use these; see keylogger_hook for the keylogging pattern.'
  },
  {
    id: 'clipboard', kind: 'group', category: 'collection', signal: 'low', maxSignal: 'medium',
    capability: 'Clipboard access',
    technique: T('T1115', 'Clipboard Data'),
    apis: ['GetClipboardData', 'SetClipboardData', 'OpenClipboard', 'AddClipboardFormatListener', 'SetClipboardViewer', 'CountClipboardFormats']
  },
  {
    id: 'audio_capture', kind: 'group', category: 'collection', signal: 'high',
    capability: 'Microphone recording',
    technique: T('T1123', 'Audio Capture'),
    apis: ['waveInOpen', 'waveInStart', 'waveInAddBuffer'],
    strings: ['record new', 'set capture'],
    note: 'Audio input through the multimedia API; the MCI strings cover recording through mciSendString.'
  },
  {
    id: 'video_capture', kind: 'group', category: 'collection', signal: 'high',
    capability: 'Webcam capture',
    technique: T('T1125', 'Video Capture'),
    apis: ['capCreateCaptureWindow', 'capGetDriverDescription']
  },
  {
    id: 'screen_desktop_dup', kind: 'group', category: 'collection', signal: 'high', maxSignal: 'medium',
    capability: 'Desktop duplication / window printing',
    technique: T('T1113', 'Screen Capture'),
    apis: ['PrintWindow'],
    strings: ['IDXGIOutputDuplication', 'DuplicateOutput']
  },

  // ------------------------------------------------------------- privilege
  {
    id: 'privilege_adjust', kind: 'group', category: 'privilege', signal: 'low',
    capability: 'Token privilege adjustment',
    technique: null,
    apis: ['AdjustTokenPrivileges', 'LookupPrivilegeValue', 'RtlAdjustPrivilege', 'NtAdjustPrivilegesToken', 'OpenProcessToken'],
    note: 'Installers enable shutdown / backup privileges this way.'
  },
  {
    id: 'privilege_sensitive_names', kind: 'group', category: 'privilege', signal: 'low',
    capability: 'Sensitive privilege names',
    technique: null,
    strings: ['SeDebugPrivilege', 'SeTcbPrivilege', 'SeImpersonatePrivilege', 'SeAssignPrimaryTokenPrivilege', 'SeLoadDriverPrivilege', 'SeTakeOwnershipPrivilege', 'SeBackupPrivilege', 'SeRestorePrivilege', 'SeCreateTokenPrivilege'],
    note: 'Enabling these is a step in token manipulation (T1134) and credential dumping; administrative tools enable them as well.'
  },
  {
    id: 'token_impersonation', kind: 'group', category: 'privilege', signal: 'high',
    capability: 'Token impersonation / process creation with a token',
    technique: T('T1134', 'Access Token Manipulation'),
    apis: ['ImpersonateLoggedOnUser', 'DuplicateTokenEx', 'SetThreadToken', 'CreateProcessWithTokenW', 'CreateProcessAsUser', 'LogonUser', 'ImpersonateNamedPipeClient', 'NtImpersonateThread', 'ImpersonateSelf'],
    note: 'Services impersonate clients with the same calls.'
  },
  {
    id: 'uac_bypass', kind: 'group', category: 'privilege', signal: 'high',
    capability: 'Known UAC bypass artefacts',
    technique: T('T1548.002', 'Abuse Elevation Control Mechanism: Bypass User Account Control'),
    strings: ['ms-settings\\Shell\\Open\\command', 'mscfile\\shell\\open\\command', 'Folder\\shell\\open\\command', 'exefile\\shell\\open\\command', 'fodhelper.exe', 'computerdefaults.exe', 'sdclt.exe', 'eventvwr.exe', 'DelegateExecute', 'Elevation:Administrator!new:', 'cmstp.exe'],
    note: 'Auto-elevating program names and the registry keys they consult.'
  },

  // ------------------------------------------------------------- defense evasion
  {
    id: 'amsi_etw_tamper', kind: 'group', category: 'defense-evasion', signal: 'high',
    capability: 'AMSI / ETW function references (possible patching)',
    technique: null,
    apis: ['AmsiScanBuffer', 'AmsiScanString', 'AmsiInitialize', 'AmsiOpenSession', 'EtwEventWrite', 'EtwEventWriteFull', 'NtTraceEvent', 'EtwNotificationRegister', 'NtTraceControl'],
    strings: ['amsi.dll'],
    note: 'Script hosts and security products call AMSI legitimately; a string reference used with GetProcAddress and VirtualProtect is the usual patching pattern (T1562.001). ETW write functions are imported by many system components.'
  },
  {
    id: 'defender_tamper', kind: 'group', category: 'defense-evasion', signal: 'high',
    capability: 'Microsoft Defender configuration tampering',
    technique: T('T1562.001', 'Impair Defenses: Disable or Modify Tools'),
    strings: ['DisableAntiSpyware', 'DisableRealtimeMonitoring', 'DisableBehaviorMonitoring', 'DisableIOAVProtection', 'Set-MpPreference', 'Add-MpPreference', 'Windows Defender\\Exclusions', 'ExclusionPath', 'TamperProtection']
  },
  {
    id: 'event_log_clear', kind: 'group', category: 'defense-evasion', signal: 'high',
    capability: 'Event log clearing',
    technique: T('T1070.001', 'Indicator Removal: Clear Windows Event Logs'),
    apis: ['ClearEventLog', 'EvtClearLog'],
    strings: ['wevtutil cl', 'wevtutil.exe cl', 'Clear-EventLog', 'clear-log']
  },
  {
    id: 'timestomp', kind: 'group', category: 'defense-evasion', signal: 'low',
    capability: 'File timestamp modification',
    technique: T('T1070.006', 'Indicator Removal: Timestomp'),
    apis: ['SetFileTime', 'NtSetInformationFile', 'SetFileInformationByHandle'],
    note: 'Archivers and copy tools restore timestamps with SetFileTime; only suspicious together with other indicators.'
  },
  {
    id: 'alternate_data_streams', kind: 'group', category: 'defense-evasion', signal: 'high',
    capability: 'NTFS alternate data streams',
    technique: null,
    apis: ['FindFirstStreamW', 'FindNextStreamW', 'NtQueryInformationFile'],
    strings: ['::$DATA', ':Zone.Identifier'],
    note: 'Hiding data in streams is T1564.004; deleting Zone.Identifier removes the mark-of-the-web (T1553.005). Browsers write Zone.Identifier legitimately.'
  },
  {
    id: 'self_delete', kind: 'group', category: 'defense-evasion', signal: 'high',
    capability: 'Self-deletion command lines',
    technique: T('T1070.004', 'Indicator Removal: File Deletion'),
    strings: ['/c del ', 'del /f /q', 'ping 127.0.0.1 -n', 'ping -n 1 127.0.0.1', 'choice /C Y /N /D Y /T', 'timeout /t 3 & del']
  },
  {
    id: 'hidden_window', kind: 'group', category: 'defense-evasion', signal: 'low',
    capability: 'Console window hiding',
    technique: null,
    apis: ['FreeConsole', 'GetConsoleWindow', 'ShowWindow'],
    note: 'Hidden windows (T1564.003) need ShowWindow(SW_HIDE), an argument not visible here.'
  },
  {
    id: 'file_attributes_hide', kind: 'group', category: 'defense-evasion', signal: 'low', maxSignal: 'medium',
    capability: 'File attribute changes',
    technique: null,
    apis: ['SetFileAttributes'],
    note: 'Setting hidden / system attributes is T1564.001; the attribute is an argument.'
  },
  {
    id: 'process_mitigation', kind: 'group', category: 'defense-evasion', signal: 'low', maxSignal: 'low',
    capability: 'Process mitigation / DEP policy changes',
    technique: null,
    apis: ['SetProcessMitigationPolicy', 'SetProcessDEPPolicy', 'NtSetInformationProcess'],
    note: 'Browsers harden themselves with the same calls; loaders use them to block security DLLs.'
  },
  {
    id: 'critical_process', kind: 'group', category: 'defense-evasion', signal: 'high',
    capability: 'Mark process as critical (system crash on termination)',
    technique: null,
    apis: ['RtlSetProcessIsCritical', 'RtlSetThreadIsCritical'],
    note: 'Used by malware to resist termination; no single ATT&CK technique.'
  },
  {
    id: 'debug_process_control', kind: 'group', category: 'defense-evasion', signal: 'high', maxSignal: 'medium',
    capability: 'Debugging other processes',
    technique: null,
    apis: ['DebugActiveProcess', 'WaitForDebugEvent', 'ContinueDebugEvent', 'DebugActiveProcessStop', 'NtDebugActiveProcess'],
    note: 'Debuggers and crash handlers; also used for injection and anti-debug self-debugging.'
  },
  {
    id: 'exception_handler', kind: 'group', category: 'defense-evasion', signal: 'low', maxSignal: 'medium',
    capability: 'Vectored exception handlers',
    technique: null,
    apis: ['AddVectoredExceptionHandler', 'AddVectoredContinueHandler', 'RtlAddVectoredExceptionHandler'],
    note: 'Runtimes register them; loaders use them for hardware-breakpoint hooking.'
  },

  // ------------------------------------------------------------- impact / execution
  {
    id: 'recovery_inhibit', kind: 'group', category: 'impact', signal: 'high',
    capability: 'Shadow copy / backup / boot recovery removal',
    technique: T('T1490', 'Inhibit System Recovery'),
    strings: ['delete shadows', 'shadowcopy delete', 'recoveryenabled no', 'ignoreallfailures', 'delete catalog', 'resize shadowstorage', 'Delete-ShadowCopy', 'vssadmin.exe Delete', 'wbadmin delete']
  },
  {
    id: 'service_stop_kill_list', kind: 'group', category: 'impact', signal: 'high',
    capability: 'Service stop / process kill lists',
    technique: T('T1489', 'Service Stop'),
    strings: ['net stop', 'sc stop', 'taskkill /f /im', 'taskkill /im', 'Stop-Service', 'sqlservr.exe', 'sqlwriter.exe', 'MSSQLSERVER', 'SQLWriter', 'oracle.exe', 'ocssd.exe', 'dbsnmp.exe', 'synctime.exe', 'agntsvc.exe', 'isqlplussvc.exe', 'xfssvccon.exe', 'mydesktopservice.exe', 'ocautoupds.exe', 'encsvc.exe', 'tbirdconfig.exe', 'mydesktopqos.exe', 'ocomm.exe', 'dbeng50.exe', 'sqbcoreservice.exe', 'infopath.exe', 'msaccess.exe', 'mspub.exe', 'onenote.exe', 'thebat.exe', 'steam.exe', 'VeeamTransportSvc', 'VeeamDeploymentService', 'BackupExecVSSProvider', 'MSExchangeIS', 'vmms.exe'],
    minStrings: 4,
    note: 'Four or more stop / kill targets are required. Killing processes to unlock files is often listed under T1489 as well.'
  },
  {
    id: 'system_shutdown', kind: 'group', category: 'impact', signal: 'low', maxSignal: 'medium',
    capability: 'System shutdown / reboot / crash',
    technique: T('T1529', 'System Shutdown/Reboot'),
    apis: ['ExitWindowsEx', 'InitiateSystemShutdown', 'InitiateSystemShutdownEx', 'InitiateShutdown', 'NtShutdownSystem', 'NtRaiseHardError'],
    note: 'Installers request reboots with the same calls.'
  },
  {
    id: 'raw_disk_access', kind: 'group', category: 'impact', signal: 'high',
    capability: 'Raw physical disk / volume access',
    technique: null,
    strings: ['\\\\.\\PhysicalDrive', '\\\\.\\PHYSICALDRIVE0', '\\Device\\Harddisk0\\DR0', '\\\\.\\C:'],
    note: 'Disk wipers (T1561) and bootkits write raw sectors; disk utilities do too.'
  },
  {
    id: 'removable_media', kind: 'group', category: 'lateral-movement', signal: 'high',
    capability: 'Autorun file on removable media',
    technique: T('T1091', 'Replication Through Removable Media'),
    strings: ['autorun.inf']
  },
  {
    id: 'powershell_command', kind: 'group', category: 'execution', signal: 'high',
    capability: 'PowerShell command lines with evasion flags',
    technique: T('T1059.001', 'Command and Scripting Interpreter: PowerShell'),
    strings: ['-EncodedCommand', 'powershell -enc', 'powershell.exe -enc', '-ExecutionPolicy Bypass', '-ep bypass', '-exec bypass', '-WindowStyle Hidden', '-w hidden', 'FromBase64String', 'Invoke-Expression', 'IEX(']
  },
  {
    id: 'cmd_command', kind: 'group', category: 'execution', signal: 'low', maxSignal: 'low',
    capability: 'Command interpreter invocation',
    technique: T('T1059.003', 'Command and Scripting Interpreter: Windows Command Shell'),
    strings: ['cmd.exe /c', 'cmd /c', 'cmd.exe /k', 'cmd /k', 'cmd.exe /q /c'],
    note: 'Programs that shell out to run commands.'
  },
  {
    id: 'script_hosts', kind: 'group', category: 'execution', signal: 'high', maxSignal: 'medium',
    capability: 'Script host / LOLBin invocation',
    technique: null,
    strings: ['wscript.exe', 'cscript.exe', 'mshta.exe', 'rundll32.exe', 'regsvr32.exe', 'msiexec.exe /q', 'certutil.exe', 'installutil.exe', 'regasm.exe', 'msbuild.exe'],
    note: 'Signed system binary proxy execution (T1218) depends on how each program is used.'
  },
  {
    id: 'process_creation', kind: 'group', category: 'execution', signal: 'low',
    capability: 'Process creation / shell execution',
    technique: null,
    apis: ['CreateProcess', 'WinExec', 'ShellExecute', 'ShellExecuteEx', 'CreateProcessAsUser', 'CreateProcessInternal', 'NtCreateUserProcess'],
    note: 'Starting other programs is ordinary behaviour.'
  },
  {
    id: 'remote_memory_access', kind: 'group', category: 'injection', signal: 'high',
    capability: 'Read / write / allocate memory of another process',
    technique: null,
    apis: ['VirtualAllocEx', 'WriteProcessMemory', 'NtWriteVirtualMemory', 'VirtualProtectEx', 'NtAllocateVirtualMemory', 'NtProtectVirtualMemory', 'CreateRemoteThread', 'NtCreateThreadEx', 'RtlCreateUserThread', 'NtUnmapViewOfSection', 'NtMapViewOfSection', 'NtQueueApcThread', 'SetThreadContext', 'NtSetContextThread'],
    note: 'Individual cross-process primitives; the injection sequences above show whether they form a complete chain.'
  },
  {
    id: 'remote_memory_read', kind: 'group', category: 'discovery', signal: 'low',
    capability: 'Reading memory of another process',
    technique: null,
    apis: ['ReadProcessMemory', 'NtReadVirtualMemory', 'Toolhelp32ReadProcessMemory', 'VirtualQueryEx'],
    note: 'Debuggers, profilers and crash reporters read other processes.'
  },

  // ------------------------------------------------------------- loading / drivers
  {
    id: 'driver_loading', kind: 'group', category: 'privilege', signal: 'high',
    capability: 'Kernel driver loading',
    technique: null,
    apis: ['NtLoadDriver', 'NtUnloadDriver'],
    strings: ['\\Registry\\Machine\\System\\CurrentControlSet\\Services\\'],
    note: 'Loading a driver directly through the native API is used for vulnerable-driver attacks (T1068 / T1543.003); legitimate driver installers usually go through the service manager.'
  },
  {
    id: 'device_enumeration', kind: 'group', category: 'discovery', signal: 'low', maxSignal: 'low',
    capability: 'Loaded driver enumeration',
    technique: null,
    apis: ['EnumDeviceDrivers', 'GetDeviceDriverBaseName', 'GetDeviceDriverFileName'],
    note: 'Used to find kernel base addresses or security drivers; also by system information tools.'
  },
  {
    id: 'dynamic_api_resolution', kind: 'group', category: 'loading', signal: 'low',
    capability: 'Run-time API resolution',
    technique: null,
    apis: ['GetProcAddress', 'LoadLibrary', 'LoadLibraryEx', 'GetModuleHandle', 'LdrLoadDll', 'LdrGetProcedureAddress', 'LdrGetProcedureAddressEx', 'LdrGetDllHandle', 'LdrGetDllHandleEx'],
    note: 'Nearly every program resolves some functions at run time. Hash-based resolution (T1027.007) is detected separately.'
  },
  {
    id: 'native_loader', kind: 'group', category: 'loading', signal: 'high',
    capability: 'Native loader functions (Ldr*)',
    technique: null,
    apis: ['LdrLoadDll', 'LdrGetProcedureAddress', 'LdrGetProcedureAddressEx', 'LdrGetDllHandle', 'LdrGetDllHandleEx'],
    note: 'Calling the loader below LoadLibrary avoids hooks on kernel32 functions.'
  },
  {
    id: 'memory_exec_local', kind: 'group', category: 'injection', signal: 'low',
    capability: 'Executable memory in own process',
    technique: null,
    apis: ['VirtualAlloc', 'VirtualProtect', 'HeapCreate', 'NtAllocateVirtualMemory', 'NtProtectVirtualMemory', 'FlushInstructionCache', 'VirtualAllocFromApp', 'VirtualAlloc2FromApp', 'VirtualProtectFromApp'],
    note: 'JIT compilers and runtimes allocate executable memory; shellcode loaders do the same.'
  },
  {
    id: 'callback_execution', kind: 'group', category: 'injection', signal: 'low',
    capability: 'Callback / fiber execution primitives',
    technique: null,
    apis: ['EnumSystemLocales', 'EnumUILanguages', 'EnumDateFormats', 'CertEnumSystemStore', 'CreateFiber', 'ConvertThreadToFiber', 'SwitchToFiber', 'CreateTimerQueueTimer'],
    note: 'Function-pointer callbacks that shellcode loaders use to start code without CreateThread; all have ordinary uses.'
  },
  {
    id: 'resource_payload', kind: 'group', category: 'loading', signal: 'low',
    capability: 'Embedded resource loading',
    technique: null,
    apis: ['FindResource', 'FindResourceEx', 'LoadResource', 'LockResource', 'SizeofResource'],
    note: 'Version and UI resources are loaded the same way as embedded payloads.'
  },
  {
    id: 'file_drop', kind: 'group', category: 'file', signal: 'low',
    capability: 'File creation / copy / move',
    technique: null,
    apis: ['CreateFile', 'WriteFile', 'CopyFile', 'CopyFileEx', 'MoveFile', 'MoveFileEx', 'GetTempPath', 'GetTempFileName', 'DeleteFile', 'CreateFile2'],
    note: 'Basic file I/O, present in nearly every program.'
  },
  {
    id: 'registry_write', kind: 'group', category: 'file', signal: 'low',
    capability: 'Registry writes / deletes',
    technique: null,
    apis: ['RegSetValueEx', 'RegSetValue', 'RegCreateKeyEx', 'RegCreateKey', 'RegDeleteKey', 'RegDeleteValue', 'RegDeleteTree', 'RegSetKeyValue', 'NtSetValueKey', 'NtDeleteKey', 'NtDeleteValueKey', 'RegCreateKeyTransacted', 'RegDeleteKeyTransacted', 'RegDeleteKeyValue', 'RegCopyTree', 'RegSetKeySecurity'],
    note: 'Settings storage; the persistence rules look for the specific autostart keys.'
  },
  {
    id: 'registry_hive_save', kind: 'group', category: 'credential-access', signal: 'high',
    capability: 'Registry hive save / load / replace',
    technique: null,
    apis: ['RegSaveKey', 'RegSaveKeyEx', 'RegLoadKey', 'RegReplaceKey', 'RegRestoreKey', 'NtSaveKey', 'NtLoadKey'],
    note: 'Saving the SAM / SECURITY / SYSTEM hives is T1003.002; backup and profile tools also save hives.'
  },
  {
    id: 'process_suspend', kind: 'group', category: 'defense-evasion', signal: 'high',
    capability: 'Whole-process suspend / resume',
    technique: null,
    apis: ['NtSuspendProcess', 'NtResumeProcess', 'DebugSetProcessKillOnExit'],
    note: 'Freezing a whole process is used against security agents; process managers do it on request.'
  },
  {
    id: 'process_termination', kind: 'group', category: 'impact', signal: 'low',
    capability: 'Terminate other processes or threads',
    technique: null,
    apis: ['TerminateProcess', 'NtTerminateProcess', 'TerminateThread', 'NtTerminateThread', 'TerminateJobObject'],
    note: 'Most programs terminate processes they started; see service_stop_kill_list for kill lists.'
  },
  {
    id: 'remote_registry', kind: 'group', category: 'lateral-movement', signal: 'high',
    capability: 'Remote registry connection',
    technique: null,
    apis: ['RegConnectRegistry', 'RegConnectRegistryEx'],
    note: 'Reads or writes the registry of another machine (discovery T1012 or lateral movement, depending on use).'
  },
  {
    id: 'share_creation', kind: 'group', category: 'lateral-movement', signal: 'high', maxSignal: 'medium',
    capability: 'Network share creation / modification',
    technique: null,
    apis: ['NetShareAdd', 'NetShareSetInfo', 'NetShareDel'],
    note: 'Creates or changes file shares, used for staging (T1074.002) and by administration tools.'
  },
  {
    id: 'firmware_variables', kind: 'group', category: 'persistence', signal: 'high', maxSignal: 'medium',
    capability: 'UEFI firmware variable access',
    technique: null,
    apis: ['GetFirmwareEnvironmentVariable', 'GetFirmwareEnvironmentVariableEx', 'SetFirmwareEnvironmentVariable', 'SetFirmwareEnvironmentVariableEx', 'NtQuerySystemEnvironmentValueEx', 'NtSetSystemEnvironmentValueEx', 'NtEnumerateSystemEnvironmentValuesEx'],
    note: 'Writing UEFI variables is part of bootkit persistence (T1542.001 / T1542.003); reading them is also used to detect firmware type or Secure Boot state.'
  },
  {
    id: 'runs_as_service', kind: 'group', category: 'execution', signal: 'low', maxSignal: 'medium',
    capability: 'Runs as a Windows service',
    technique: null,
    apis: ['StartServiceCtrlDispatcher', 'RegisterServiceCtrlHandler', 'RegisterServiceCtrlHandlerEx', 'SetServiceStatus'],
    note: 'The program implements a service main routine.'
  },
  {
    id: 'native_api', kind: 'native', category: 'execution', signal: 'high',
    capability: 'Direct native API (Nt / Zw) imports from ntdll',
    technique: T('T1106', 'Native API'),
    apis: [],
    note: 'A user-mode program importing Nt / Zw functions directly instead of the documented Win32 wrappers. Computed from all ntdll imports; system components do this routinely.'
  }
];

/**
 * Rule API names that the WinAPI export dataset does not contain, with the reason
 * they are still matched. Every other rule name exists in the dataset (checked by
 * the test suite).
 */
export const NOT_IN_DATASET = {
  CreateProcessInternal: 'Undocumented kernel32 / kernelbase export CreateProcessInternalW; the dataset lists only documented and phnt functions.',
  FlushEfsCache: 'Undocumented advapi32 export used to flush EFS keys; not in the dataset.',
  SystemFunction025: 'advapi32 / cryptbase export (DES-based hash decryption of SAM data) with no documented name; not in the dataset.',
  SystemFunction027: 'advapi32 / cryptbase export (DES-based hash decryption of SAM data) with no documented name; not in the dataset.',
  SystemFunction032: 'advapi32 / cryptbase export implementing RC4; not in the dataset.',
  SystemFunction033: 'advapi32 / cryptbase export implementing RC4 (alias of 032); not in the dataset.',
  SystemFunction040: 'advapi32 / cryptbase export behind RtlEncryptMemory; the dataset lists only the RtlEncryptMemory macro name.',
  SystemFunction041: 'advapi32 / cryptbase export behind RtlDecryptMemory; the dataset lists only the RtlDecryptMemory macro name.',
  VaultEnumerateItems: 'vaultcli.dll export; the dataset has no vaultcli module.',
  VaultEnumerateVaults: 'vaultcli.dll export; the dataset has no vaultcli module.',
  VaultGetItem: 'vaultcli.dll export; the dataset has no vaultcli module.',
  VaultOpenVault: 'vaultcli.dll export; the dataset has no vaultcli module.'
};

// ---------------------------------------------------------------------------
// MalAPI reference pages. Only names for which https://malapi.io/winapi/<Name>
// returned HTTP 200 (verified 2026-12-09; the site answers 404 for unknown names)
// are listed. Names are the page spelling.
// ---------------------------------------------------------------------------
export const MALAPI_PAGES = [
  'AddVectoredExceptionHandler', 'AdjustTokenPrivileges', 'AmsiScanBuffer', 'AttachThreadInput', 'BCryptDecrypt', 'BitBlt', 'CallNextHookEx',
  'CheckRemoteDebuggerPresent', 'ConnectNamedPipe', 'ContinueDebugEvent', 'ControlService', 'ControlServiceExA', 'ConvertThreadToFiber', 'CopyFileA',
  'CopyFileExA', 'CountClipboardFormats', 'CreateFiber', 'CreateFile2', 'CreateFileA', 'CreateFileMappingA', 'CreateProcessA',
  'CreateProcessAsUserA', 'CreateProcessInternal', 'CreateProcessWithTokenW', 'CreateRemoteThread', 'CreateServiceA', 'CreateThread',
  'CreateTimerQueueTimer', 'CreateToolhelp32Snapshot', 'CryptAcquireContextA', 'CryptBinaryToStringA', 'CryptCreateHash', 'CryptDecrypt',
  'CryptDeriveKey', 'CryptEncrypt', 'CryptGenRandom', 'CryptHashData', 'CryptProtectData', 'CryptSetKeyParam', 'CryptStringToBinaryA',
  'DebugActiveProcess', 'DebugActiveProcessStop', 'DecryptFileA', 'DeleteFileA', 'DeleteService', 'DnsQueryEx', 'DnsQuery_A', 'DuplicateToken',
  'EncryptFileA', 'EnumChildWindows', 'EnumDesktopWindows', 'EnumDeviceDrivers', 'EnumDisplayMonitors', 'EnumProcessModules', 'EnumProcessModulesEx',
  'EnumProcesses', 'EnumResourceTypesA', 'EnumSystemLocalesA', 'EnumUILanguagesW', 'EnumWindows', 'EtwEventWrite', 'ExitWindowsEx', 'FindFirstFileA',
  'FindFirstUrlCacheEntryA', 'FindNextFileA', 'FindNextUrlCacheEntryA', 'FindResourceA', 'FindResourceExA', 'FindWindowA', 'FindWindowExA',
  'FlushEfsCache', 'FtpPutFileA', 'GetAdaptersInfo', 'GetAsyncKeyState', 'GetClipboardData', 'GetComputerNameA', 'GetCurrentHwProfileA', 'GetDC',
  'GetDesktopWindow', 'GetDriveTypeA', 'GetForegroundWindow', 'GetIpNetTable', 'GetKeyNameTextA', 'GetKeyState', 'GetKeyboardState',
  'GetLogicalDrives', 'GetLogicalProcessorInformation', 'GetMessageA', 'GetModuleBaseNameA', 'GetModuleFileNameExA', 'GetModuleHandleA',
  'GetNativeSystemInfo', 'GetProcAddress', 'GetRawInputData', 'GetSystemDefaultLangID', 'GetSystemInfo', 'GetTempFileNameA', 'GetTempPathA',
  'GetThreadContext', 'GetTickCount', 'GetTickCount64', 'GetUserNameA', 'GetVersionExA', 'GetWindowDC', 'GetWindowTextA', 'GetWindowThreadProcessId',
  'GlobalMemoryStatusEx', 'HeapCreate', 'HttpAddRequestHeadersA', 'HttpOpenRequestA', 'HttpSendRequestA', 'HttpSendRequestExA', 'IcmpSendEcho',
  'ImpersonateLoggedOnUser', 'InternetConnectA', 'InternetOpenA', 'InternetOpenUrlA', 'InternetReadFile', 'InternetReadFileExA',
  'InternetSetOptionA', 'InternetWriteFile', 'IsDebuggerPresent', 'IsWow64Process', 'LdrLoadDll', 'LoadLibraryA', 'LoadLibraryExA', 'LoadResource',
  'LockResource', 'LookupPrivilegeValueA', 'MapViewOfFile', 'MapViewOfFile3', 'MapVirtualKeyA', 'MapVirtualKeyExA', 'Module32First', 'Module32Next',
  'MoveFileA', 'MoveFileExA', 'NetShareAdd', 'NetShareCheck', 'NetShareEnum', 'NetShareGetInfo', 'NetShareSetInfo', 'NtAdjustPrivilegesToken',
  'NtAllocateVirtualMemory', 'NtClose', 'NtContinue', 'NtCreateProcess', 'NtCreateProcessEx', 'NtCreateSection', 'NtCreateThread',
  'NtCreateThreadEx', 'NtCreateUserProcess', 'NtDelayExecution', 'NtDeleteKey', 'NtDeleteValueKey', 'NtDuplicateObject', 'NtLoadDriver',
  'NtMapViewOfSection', 'NtOpenProcess', 'NtOpenSection', 'NtOpenThread', 'NtProtectVirtualMemory', 'NtQueryDirectoryFile',
  'NtQueryInformationProcess', 'NtQuerySystemEnvironmentValueEx', 'NtQuerySystemInformation', 'NtQueueApcThread', 'NtQueueApcThreadEx',
  'NtQueueApcThreadEx2', 'NtReadVirtualMemory', 'NtResumeProcess', 'NtResumeThread', 'NtSetContextThread', 'NtSetInformationProcess',
  'NtSetInformationThread', 'NtSetSystemEnvironmentValueEx', 'NtSetValueKey', 'NtShutdownSystem', 'NtSuspendProcess', 'NtSystemDebugControl',
  'NtTerminateProcess', 'NtTerminateThread', 'NtUnmapViewOfSection', 'NtWriteVirtualMemory', 'OpenClipboard', 'OpenProcess', 'OpenProcessToken',
  'OpenSCManagerA', 'OpenServiceA', 'OpenThread', 'OutputDebugStringA', 'PeekMessageA', 'PostMessageA', 'Process32First', 'Process32Next',
  'QueryPerformanceCounter', 'QueueUserAPC', 'ReadProcessMemory', 'RegConnectRegistryA', 'RegCopyTreeA', 'RegCreateKeyA', 'RegCreateKeyExA',
  'RegCreateKeyTransactedA', 'RegDeleteKeyA', 'RegDeleteKeyTransactedA', 'RegDeleteKeyValueA', 'RegDeleteTreeA', 'RegDeleteValueA', 'RegEnumKeyA',
  'RegEnumKeyExA', 'RegEnumValueA', 'RegGetValueA', 'RegLoadKeyA', 'RegQueryInfoKeyA', 'RegQueryValueExA', 'RegReplaceKeyA', 'RegRestoreKeyA',
  'RegSaveKeyA', 'RegSaveKeyExA', 'RegSetKeySecurity', 'RegSetKeyValueA', 'RegSetValueExA', 'RegisterHotKey', 'RegisterRawInputDevices',
  'ResumeThread', 'RtlCreateHeap', 'RtlEthernetStringToAddressA', 'RtlGetVersion', 'RtlIpv4StringToAddressA', 'RtlIpv6StringToAddressA',
  'RtlSetProcessIsCritical', 'SendMessageA', 'SendNotifyMessageA', 'SetClipboardData', 'SetFileAttributesA', 'SetFileInformationByHandle',
  'SetFileTime', 'SetProcessDEPPolicy', 'SetProcessMitigationPolicy', 'SetPropA', 'SetThreadContext', 'SetThreadToken', 'SetWaitableTimer',
  'SetWinEventHook', 'SetWindowLongA', 'SetWindowLongPtrA', 'SetWindowsHookExA', 'ShellExecuteA', 'ShellExecuteExA', 'ShowWindow', 'SizeofResource',
  'StartServiceA', 'StartServiceCtrlDispatcherA', 'StretchBlt', 'SuspendThread', 'SwitchToFiber', 'SystemFunction032', 'TerminateProcess',
  'TerminateThread', 'Thread32First', 'Thread32Next', 'Toolhelp32ReadProcessMemory', 'URLDownloadToCacheFileA', 'URLDownloadToFileA',
  'URLOpenBlockingStreamA', 'URLOpenStreamA', 'UnhookWindowsHookEx', 'UpdateProcThreadAttribute', 'UuidFromStringA', 'VirtualAlloc', 'VirtualAlloc2',
  'VirtualAlloc2FromApp', 'VirtualAllocEx', 'VirtualAllocExNuma', 'VirtualAllocFromApp', 'VirtualProtect', 'VirtualProtectEx',
  'VirtualProtectFromApp', 'VirtualQueryEx', 'WNetAddConnection2A', 'WNetAddConnectionA', 'WNetEnumResourceA', 'WNetOpenEnumA', 'WSAIoctl',
  'WSASocketA', 'WSAStartup', 'WaitForDebugEvent', 'WinExec', 'Wow64SetThreadContext', 'WriteFile', 'WriteProcessMemory', 'accept', 'bind',
  'connect', 'gethostbyname', 'listen', 'recv', 'send', 'socket', 'timeGetTime'
];

const MALAPI_SET = new Set(MALAPI_PAGES);
const MALAPI_LOWER = new Map(MALAPI_PAGES.map((n) => [n.toLowerCase(), n]));

function malapiPage(name) {
  const base = parseApiEntry(name).name;
  for (const c of [base, base + 'A', base + 'W', base.replace(/^Nt/, 'Zw'), base.replace(/^Zw/, 'Nt')]) {
    if (MALAPI_SET.has(c)) return c;
  }
  const l = MALAPI_LOWER.get(base.toLowerCase());
  return l || null;
}

// ---------------------------------------------------------------------------
// Name normalisation
// ---------------------------------------------------------------------------
const EX_DISTINCT = new Set(['virtualalloc', 'virtualprotect', 'virtualquery', 'virtualfree', 'virtuallock', 'virtualunlock']);

function stripAW(name) {
  if (/_[AW]$/.test(name)) return name.slice(0, -2);
  if (/[a-z0-9][AW]$/.test(name)) return name.slice(0, -1);
  return name;
}
function stripEx(name) {
  if (/[a-z0-9]Ex$/.test(name) && !EX_DISTINCT.has(name.slice(0, -2).toLowerCase())) return name.slice(0, -2);
  return name;
}
function ntTwin(lower) { return lower.startsWith('zw') ? 'nt' + lower.slice(2) : lower; }

/** Canonical key of a rule API name (A/W removed, Zw -> Nt, lowercase). */
export function canonicalApiKey(name) { return ntTwin(stripAW(name).toLowerCase()); }

/** All keys an imported / found name can match: itself, A/W-stripped, Ex-stripped. */
export function importKeys(name) {
  const n = String(name || '');
  const aw = stripAW(n);
  const ex = stripEx(aw);
  const out = new Set([n.toLowerCase(), aw.toLowerCase(), ex.toLowerCase()].map(ntTwin));
  return [...out];
}

function parseApiEntry(entry) {
  const i = entry.indexOf('!');
  if (i < 0) return { name: entry, modules: null };
  return { name: entry.slice(i + 1), modules: entry.slice(0, i).split('|').map((m) => m.toLowerCase()) };
}

function normModule(dll) {
  let m = String(dll || '').toLowerCase();
  if (m.endsWith('.dll')) m = m.slice(0, -4);
  return m;
}

// Strings: only identifiers that look like Windows API names are matched, so
// generic words (send, connect, select) never count as string evidence.
function stringMatchable(name) {
  return name.length >= 6 && (/[a-z0-9][A-Z]/.test(name) || name.includes('_'));
}

// Every rule API, its canonical key and module constraint.
function ruleApis(rule) {
  const out = [];
  const push = (e) => out.push(e);
  if (rule.kind === 'sequence') for (const s of rule.steps) for (const a of s.any) push(a);
  else for (const a of rule.apis || []) push(a);
  return out;
}

/** Every distinct API name referenced by WINDOWS_RULES (module constraints removed). */
export function allRuleApiNames(rules = WINDOWS_RULES) {
  const s = new Set();
  for (const r of rules) for (const e of ruleApis(r)) s.add(parseApiEntry(e).name);
  return [...s].sort();
}

// ---------------------------------------------------------------------------
// Measured benign firing rate per rule: % of 342 ordinary native (non-.NET) PE
// files on this corpus (node_modules, Python, dotnet, rustup, applications,
// Sysinternals; offensive tool folders and test fixtures excluded), 2026-12-09.
// ---------------------------------------------------------------------------
export const BENIGN_RATES = {
  account_creation: 0, account_discovery: 1.2, alternate_data_streams: 5, amsi_etw_tamper: 0.3, anti_analysis_timing: 88.9,
  anti_analysis_tools: 0.6, anti_debug: 6.7, anti_debug_common: 78.1, anti_vm: 1.2, audio_capture: 0, browser_credentials: 0,
  cache_history_discovery: 0, callback_execution: 36.3, clipboard: 10.2, cmd_command: 1.5, credential_manager: 0.3, credential_prompt: 0.9,
  critical_process: 0, crypto_capi: 7.9, crypto_cng: 4.7, crypto_efs: 0, crypto_encoding: 0, crypto_rc4_systemfunction: 0,
  debug_process_control: 0.9, defender_tamper: 0, device_enumeration: 0, domain_discovery: 6.4, dpapi: 0.6, driver_loading: 4.7,
  dynamic_api_resolution: 90.4, event_log_clear: 0.6, exception_handler: 11.7, file_attributes_hide: 14.3, file_discovery: 64,
  file_drop: 79.5, firmware_variables: 0.3, hidden_window: 19.3, inject_apc: 0, inject_atom_bombing: 0, inject_doppelganging: 0,
  inject_early_bird_apc: 0, inject_extra_window_memory: 1.8, inject_process_from_section: 0, inject_process_hollowing: 0,
  inject_propagate: 0.6, inject_remote_thread: 3.5, inject_section_mapping: 0.6, inject_thread_hijack: 1.2, input_hooks: 8.2,
  keylogger_hook: 1.5, language_discovery: 45, logon_sessions: 1.2, lsass_dump: 0, lsass_reference: 0.6, memory_exec_local: 43,
  minidump: 3.2, module_thread_enum: 13.2, native_api: 10.5, native_loader: 0, net_dns: 2, net_download: 0.3, net_firewall: 0,
  net_icmp: 0.6, net_listener: 8.8, net_raw_pipe: 8.8, net_sockets: 17.8, net_winhttp: 4.7, net_wininet: 0.6, network_config_discovery: 2,
  network_connections_discovery: 2.3, network_drive_connect: 7.9, ntdll_unhooking: 1.2, persistence_accessibility: 0,
  persistence_appinit: 1.8, persistence_at_job: 0, persistence_com_hijack: 5.8, persistence_ifeo: 1.8, persistence_lsa_packages: 1.8,
  persistence_run_key: 3.8, persistence_scheduled_task: 0, persistence_service: 9.1, persistence_startup_folder: 0,
  persistence_winlogon: 1.2, persistence_wmi_subscription: 2.3, powershell_command: 1.2, ppid_spoofing: 1.5, privilege_adjust: 29.5,
  privilege_sensitive_names: 17.5, process_creation: 39.5, process_discovery: 15.2, process_mitigation: 1.8, process_suspend: 2.3,
  process_termination: 85.1, ransomware_pattern: 0, raw_disk_access: 1.5, rdp_settings: 2.3, recovery_inhibit: 0, registry_hive_save: 2.9,
  registry_query: 55, registry_write: 51.8, remote_memory_access: 8.2, remote_memory_read: 5, remote_registry: 3.5, removable_media: 0,
  resource_payload: 18.7, reverse_shell: 3.2, runs_as_service: 5.8, sam_secrets: 0, screen_capture_gdi: 3.2, screen_desktop_dup: 0,
  script_hosts: 1.8, security_software_discovery: 0, self_delete: 0, service_control: 14.6, service_stop_kill_list: 0, share_creation: 0.6,
  share_discovery: 1.5, shellcode_address_decoding: 0, sleep_obfuscation: 0, smb_admin_shares: 9.4, system_info_discovery: 59.1,
  system_shutdown: 2, timestomp: 24.3, token_impersonation: 9.1, token_theft: 4.1, uac_bypass: 1.8, user_discovery: 14.6, video_capture: 0,
  window_discovery: 11.7, winrm: 0, wmi_use: 1.5
};
export const BENIGN_CORPUS_SIZE = 342;

/** Signal level for a benign firing rate (%). */
export function signalForRate(rate) {
  if (rate < 2) return 'high';
  if (rate < 15) return 'medium';
  return 'low';
}
const SIGNAL_RANK = { high: 0, medium: 1, low: 2 };
const capSignal = (sig, max) => (max && SIGNAL_RANK[sig] < SIGNAL_RANK[max] ? max : sig);

// Final rule signal = the weaker of the rate-derived level and the expert
// ceiling `maxSignal` (set on rules that describe ordinary functionality which
// is only meaningful in combination: rarity in the corpus alone is not enough).
for (const rule of WINDOWS_RULES) {
  const r = BENIGN_RATES[rule.id];
  rule.benignRate = typeof r === 'number' ? r : null;
  // A rule without a measurement keeps the hand-set signal.
  rule.rateSignal = rule.benignRate !== null ? signalForRate(rule.benignRate) : rule.signal;
  rule.signal = capSignal(rule.rateSignal, rule.maxSignal);
}

// refs: one MalAPI link per API that has a page.
for (const rule of WINDOWS_RULES) {
  const refs = [];
  const seen = new Set();
  for (const e of ruleApis(rule)) {
    const p = malapiPage(e);
    if (p && !seen.has(p)) { seen.add(p); refs.push({ label: 'MalAPI: ' + p, api: parseApiEntry(e).name, url: 'https://malapi.io/winapi/' + p }); }
  }
  rule.refs = refs;
}

// ---------------------------------------------------------------------------
// Evidence collection
// ---------------------------------------------------------------------------
function utf16Strings(bytes, min = 5) {
  const out = [];
  const emit = (from, to) => {
    const chars = new Uint8Array((to - from) >> 1);
    for (let k = 0; k < chars.length; k++) chars[k] = bytes[from + 2 * k];
    let s = '';
    for (let k = 0; k < chars.length; k += 0x2000) s += String.fromCharCode.apply(null, chars.subarray(k, k + 0x2000));
    out.push(s);
  };
  for (const start of [0, 1]) {
    let runStart = -1;
    let i = start;
    for (; i + 1 < bytes.length; i += 2) {
      const lo = bytes[i];
      if (bytes[i + 1] === 0 && lo >= 0x20 && lo <= 0x7e) { if (runStart < 0) runStart = i; continue; }
      if (runStart >= 0 && ((i - runStart) >> 1) >= min) emit(runStart, i);
      runStart = -1;
    }
    if (runStart >= 0 && ((i - runStart) >> 1) >= min) emit(runStart, i);
  }
  return out;
}

/**
 * Collect import evidence from a PE file. Returns
 * { imports: [{ kind, module, name }], strings: [string], warnings, subsystem, isDotNet }.
 */
export function collectPEEvidence(bytes) {
  const warnings = [];
  const pe = parsePE(bytes);
  if (pe.error) return { error: pe.error };
  for (const w of pe.warnings || []) warnings.push(w);
  if (pe.importError) warnings.push(pe.importError);
  const imports = [];
  for (const imp of pe.imports || []) {
    for (const f of imp.funcs) {
      if (f.name != null && f.name !== '(unmapped)') imports.push({ kind: 'import', module: imp.dll, name: f.name });
    }
  }
  // Delay-load imports and import-by-ordinal names come from peDeep.js: the
  // same parser and the same resolution as analyzePEDeep().ordinalImports
  // (resolveOrdinal over the cross-checked ordinal table), without running the
  // full deep analysis.
  let delay = [];
  try {
    const d = peDelayImports(bytes);
    if (Array.isArray(d)) delay = d;
    else if (d && d.error) warnings.push('Delay-load imports: ' + d.error);
  } catch (e) { warnings.push('Delay-load import parsing failed: ' + e.message); }
  const ordinals = [];
  for (const imp of pe.imports || []) {
    for (const f of imp.funcs) if (f.name == null && f.ordinal != null) ordinals.push({ source: 'import', dll: imp.dll, ordinal: f.ordinal, name: resolveOrdinal(imp.dll, f.ordinal) });
  }
  for (const d of delay) {
    for (const f of d.funcs) {
      if (f.ordinal != null) ordinals.push({ source: 'delay', dll: d.dll, ordinal: f.ordinal, name: f.resolvedName });
      else if (f.name != null && f.name !== '(unmapped)') imports.push({ kind: 'delay-import', module: d.dll, name: f.name });
    }
  }
  for (const o of ordinals) {
    if (o.name) imports.push({ kind: 'ordinal', module: o.dll, name: o.name, ordinal: o.ordinal, via: o.source });
    else warnings.push('Import by ordinal ' + o.dll + ' #' + o.ordinal + ' has no known name and was not matched.');
  }
  const strings = asciiStrings(bytes, 5).concat(utf16Strings(bytes, 5));
  return { imports, ordinals, strings, warnings, subsystem: pe.subsystem, isDotNet: pe.isDotNet, isDll: (pe.characteristics & 0x2000) !== 0, pe };
}

const KIND_RANK = { import: 0, 'delay-import': 1, ordinal: 2, 'go function': 2.5, string: 3 };
const isImportKind = (k) => k === 'import' || k === 'delay-import' || k === 'ordinal' || k === 'go function';

let exportDbPromise = null;
async function exportDb() {
  if (!exportDbPromise) {
    exportDbPromise = import('../winapi/winapiData.js').then((m) => m.loadExports()).catch(() => null);
  }
  return exportDbPromise;
}
const MODULE_PREFERENCE = ['kernel32.dll', 'kernelbase.dll', 'ntdll.dll', 'advapi32.dll', 'user32.dll', 'gdi32.dll', 'ws2_32.dll', 'wininet.dll', 'winhttp.dll', 'shell32.dll', 'ole32.dll', 'crypt32.dll', 'bcrypt.dll', 'netapi32.dll'];
function guessModule(db, name) {
  if (!db) return null;
  let mods = [];
  for (const c of [name, name + 'W', name + 'A']) { mods = db.modulesOf(c); if (mods.length) break; }
  if (!mods.length) return null;
  for (const p of MODULE_PREFERENCE) if (mods.includes(p)) return p;
  return mods[0];
}

const WORD = /[A-Za-z0-9_]/;

/**
 * Find which indicator phrases occur in the strings (case-insensitive, with
 * identifier boundaries at word-character ends). One pass over the text with a
 * two-character prefix table instead of one search per phrase.
 */
export function findPhrases(strings, phrases) {
  const found = new Set();
  const byPrefix = new Map();
  for (const p of new Set(phrases)) {
    const l = p.toLowerCase();
    if (l.length < 2) continue;
    const code = (l.charCodeAt(0) << 8) | l.charCodeAt(1);
    if (!byPrefix.has(code)) byPrefix.set(code, []);
    byPrefix.get(code).push({ p, l, sw: WORD.test(l[0]), ew: WORD.test(l[l.length - 1]) });
  }
  const flag = new Uint8Array(65536);
  for (const code of byPrefix.keys()) if (code < 65536) flag[code] = 1;
  for (const raw of strings) {
    if (found.size === byPrefix.size && found.size === phrases.length) break;
    const t = raw.toLowerCase();
    const n = t.length - 1;
    for (let i = 0; i < n; i++) {
      const a = t.charCodeAt(i), b = t.charCodeAt(i + 1);
      if (a > 255 || b > 255) continue;
      const code = (a << 8) | b;
      if (!flag[code]) continue;
      for (const c of byPrefix.get(code)) {
        if (found.has(c.p) || !t.startsWith(c.l, i)) continue;
        if (c.sw && i > 0 && WORD.test(t[i - 1])) continue;
        const j = i + c.l.length;
        if (c.ew && j < t.length && WORD.test(t[j])) continue;
        found.add(c.p);
      }
    }
  }
  return found;
}

// ---------------------------------------------------------------------------
// Matching engine
// ---------------------------------------------------------------------------
/**
 * Match WINDOWS_RULES against collected evidence.
 * evidence = { imports: [{ kind, module, name }], strings: [string] }
 * options.exportDb: an ExportDb (for module names of string evidence), optional.
 */
export function matchWindowsRules(evidence, options = {}, rules = WINDOWS_RULES) {
  const db = options.exportDb || null;
  // import key -> [{ kind, module, name }]
  const impByKey = new Map();
  for (const imp of evidence.imports || []) {
    for (const k of importKeys(imp.name)) {
      if (!impByKey.has(k)) impByKey.set(k, []);
      impByKey.get(k).push(imp);
    }
  }
  // all canonical rule keys that may be matched in strings
  const strKeys = new Map(); // canonical key -> rule name
  for (const r of rules) for (const e of ruleApis(r)) {
    const { name } = parseApiEntry(e);
    if (stringMatchable(name)) strKeys.set(canonicalApiKey(name), name);
  }
  const strHits = new Map(); // canonical key -> token
  const strings = evidence.strings || [];
  const seenTok = new Set();
  for (const s of strings) {
    const toks = s.split(/[^A-Za-z0-9_]+/);
    for (const t of toks) {
      if (t.length < 6 || seenTok.has(t)) continue;
      seenTok.add(t);
      if (!stringMatchable(t)) continue;
      for (const k of importKeys(t)) if (strKeys.has(k) && !strHits.has(k)) strHits.set(k, t);
    }
  }
  const allPhrases = [];
  for (const r of rules) {
    for (const p of r.strings || []) allPhrases.push(p);
    if (r.steps) for (const st of r.steps) for (const p of st.strings || []) allPhrases.push(p);
  }
  const phraseFound = findPhrases(strings, allPhrases);
  const phrase = (p) => phraseFound.has(p);

  const apiEvidence = (entry) => {
    const { name, modules } = parseApiEntry(entry);
    const key = canonicalApiKey(name);
    const ev = [];
    for (const imp of impByKey.get(key) || []) {
      if (modules && !modules.includes(normModule(imp.module))) continue;
      ev.push({ kind: imp.kind, module: imp.module, name: imp.name, ...(imp.ordinal != null ? { ordinal: imp.ordinal } : {}) });
    }
    if (!ev.length && stringMatchable(name) && strHits.has(key)) {
      const tok = strHits.get(key);
      if (options.dropAllApiStrings || (options.dropStringKeys && (options.dropStringKeys.has(key) || importKeys(tok).some((k) => options.dropStringKeys.has(k))))) {
        if (options.droppedStrings) options.droppedStrings.add(tok);
      } else ev.push({ kind: 'string', module: guessModule(db, tok) || guessModule(db, name), name: tok });
    }
    return ev;
  };
  const dedupe = (ev) => {
    const seen = new Set();
    const out = [];
    for (const e of ev) { const k = e.kind + '|' + (e.module || '') + '|' + e.name; if (!seen.has(k)) { seen.add(k); out.push(e); } }
    out.sort((a, b) => KIND_RANK[a.kind] - KIND_RANK[b.kind]);
    return out;
  };

  const capabilities = [];
  const sequences = [];
  for (const rule of rules) {
    const base = { id: rule.id, kind: rule.kind, capability: rule.capability, category: rule.category, technique: rule.technique || null, signal: rule.signal || 'high', ruleSignal: rule.signal || 'high', rateSignal: rule.rateSignal || null, maxSignal: rule.maxSignal || null, benignRate: rule.benignRate ?? null, note: rule.note || null };
    // apply the expert ceiling last; remember when it lowered the level
    const ceil = (sig) => ({ signal: capSignal(sig, rule.maxSignal), ceilingApplied: capSignal(sig, rule.maxSignal) !== sig });
    const refsFor = (ev) => (rule.refs || []).filter((r) => ev.some((e) => !e.indicator && importKeys(e.name).includes(canonicalApiKey(r.api))));
    if (rule.kind === 'sequence') {
      const steps = rule.steps.map((st) => {
        let ev = [];
        for (const a of st.any) ev = ev.concat(apiEvidence(a));
        for (const p of st.strings || []) if (phrase(p)) ev.push({ kind: 'string', module: null, name: p, indicator: true });
        ev = dedupe(ev);
        return { role: st.role, required: !!st.required, alternatives: st.any.map((a) => parseApiEntry(a).name).concat(st.strings || []), present: ev.length > 0, viaImport: ev.some((e) => isImportKind(e.kind) || e.indicator === true), evidence: ev };
      });
      const n = steps.length;
      const present = steps.filter((s) => s.present).length;
      const minPresent = rule.minPresent || Math.max(2, n - 1);
      if (steps.some((s) => s.required && !s.present) || present < minPresent) continue;
      const allStrong = steps.filter((s) => s.present).every((s) => s.viaImport);
      let confidence;
      if (present === n && allStrong) confidence = 'high';
      else if ((present === n) || (present >= n - 1 && allStrong)) confidence = 'medium';
      else confidence = 'low';
      const allEv = dedupe(steps.flatMap((s) => s.evidence));
      // A complete sequence whose steps are all backed by imports is high
      // signal (unless the rule opts out because complete chains are common in
      // clean software); otherwise the measured rate decides, capped at medium.
      let signal = base.rateSignal || base.signal;
      if (present === n && allStrong && steps.every((st) => !st.present || st.evidence.some((e) => isImportKind(e.kind) || e.indicator)) && rule.promoteWhenComplete !== false) signal = 'high';
      else signal = capSignal(signal, 'medium');
      if (!allEv.some((e) => isImportKind(e.kind))) signal = capSignal(signal, 'medium');
      let companion = null;
      if (rule.highRequires && signal === 'high') {
        const hr = rule.highRequires;
        let hev = [];
        for (const a of hr.any || []) hev = hev.concat(apiEvidence(a));
        for (const p of hr.strings || []) if (phrase(p)) hev.push({ kind: 'string', module: null, name: p, indicator: true });
        hev = dedupe(hev);
        companion = { role: hr.role, present: hev.length > 0, evidence: hev };
        if (!hev.length) signal = 'medium';
      }
      const capped = companion && !companion.present;
      const f = {
        ...base, ...(capped ? { capability: rule.cappedCapability || base.capability, note: rule.cappedNote || base.note, technique: null, companion, companionMissing: true } : companion ? { companion } : {}),
        ...ceil(signal), refs: refsFor(allEv), confidence, completeness: present + '/' + n,
        evidence: allEv,
        missing: steps.filter((s) => !s.present).map((s) => s.role + ' (' + s.alternatives.join(' / ') + ')'),
        steps
      };
      capabilities.push(f);
      sequences.push(f);
      continue;
    }
    if (rule.kind === 'native') {
      if (options.nativeApi === false) continue;
      const ev = (evidence.imports || []).filter((i) => normModule(i.module) === 'ntdll' && /^(Nt|Zw)[A-Z]/.test(i.name)).map((i) => ({ kind: i.kind, module: i.module, name: i.name }));
      if (!ev.length) continue;
      capabilities.push({ ...base, ...ceil(base.rateSignal || base.signal), refs: refsFor(ev), confidence: 'high', evidence: dedupe(ev), missing: [] });
      continue;
    }
    let ev = [];
    for (const a of rule.apis || []) ev = ev.concat(apiEvidence(a));
    const phraseEv = [];
    for (const p of rule.strings || []) if (phrase(p)) phraseEv.push({ kind: 'string', module: null, name: p, indicator: true });
    if (rule.minStrings && phraseEv.length < rule.minStrings) phraseEv.length = 0;
    ev = dedupe(ev.concat(phraseEv));
    if (!ev.length) continue;
    let confidence;
    if (ev.some((e) => isImportKind(e.kind))) confidence = 'high';
    else if (phraseEv.length) confidence = 'medium';
    else confidence = 'low';
    const pre = base.rateSignal || base.signal;
    const signal = ev.some((e) => isImportKind(e.kind)) ? pre : capSignal(pre, 'medium');
    capabilities.push({ ...base, ...ceil(signal), refs: refsFor(ev), confidence, evidence: ev, missing: [] });
  }
  return { capabilities, sequences };
}

function buildSummary(caps, ev) {
  const high = caps.filter((c) => c.signal === 'high');
  const techniques = [...new Set(caps.filter((c) => c.technique).map((c) => c.technique.id))].sort();
  return {
    total: caps.length,
    highSignal: high.length,
    mediumSignal: caps.filter((c) => c.signal === 'medium').length,
    lowSignal: caps.filter((c) => c.signal === 'low').length,
    sequences: caps.filter((c) => c.kind === 'sequence').length,
    byConfidence: { high: caps.filter((c) => c.confidence === 'high').length, medium: caps.filter((c) => c.confidence === 'medium').length, low: caps.filter((c) => c.confidence === 'low').length },
    techniques,
    importsExamined: ev.imports.filter((i) => i.kind === 'import').length,
    delayImportsExamined: ev.imports.filter((i) => i.kind === 'delay-import').length,
    ordinalImportsResolved: ev.imports.filter((i) => i.kind === 'ordinal').length,
    stringsExamined: ev.strings.length
  };
}

/**
 * Structured Windows capability analysis of a PE file.
 * -> { capabilities: [{ id, kind, capability, category, technique, signal, confidence,
 *        evidence: [{ kind, module, name }], missing: [...], note, refs, steps? }],
 *      sequences: [...same objects for kind 'sequence'], suspiciousApis: [...], summary, warnings }
 */
const GO_RUNTIME_KEYS = new Set(GO_WIN_RUNTIME_IMPORTS.map((n) => canonicalApiKey(n)));
// string evidence to ignore in Go binaries: standard-library procs plus the
// runtime imports themselves (an imported name is also a string in the file)
const GO_STD_PROC_KEYS = new Set([...GO_STD_WIN_PROCS, ...GO_WIN_RUNTIME_IMPORTS].flatMap((n) => [canonicalApiKey(n), ...importKeys(n)]));
const GO_API_PKGS = ['golang.org/x/sys/windows'];

/**
 * Go Windows binaries: the runtime imports a fixed set of functions and the
 * standard library resolves a fixed list of APIs by name, so neither says
 * anything about the program. Remove them from the rule evidence (they are
 * reported as the Go runtime baseline), drop all string-only API evidence when
 * golang.org/x/sys/windows is linked (its proc table names about a thousand
 * APIs), and use the linked golang.org/x/sys/windows functions from pclntab as
 * direct-call evidence instead.
 */
function goAdjust(ev, go) {
  const baselineImports = [];
  const imports = [];
  for (const i of ev.imports) {
    if (GO_RUNTIME_KEYS.has(canonicalApiKey(i.name))) baselineImports.push(i);
    else imports.push(i);
  }
  const xsys = [...go.packages.keys()].some((p) => GO_API_PKGS.includes(p));
  const goCalls = [];
  const seen = new Set();
  for (const f of go.functions) {
    for (const pkg of GO_API_PKGS) {
      if (!f.startsWith(pkg + '.')) continue;
      const rest = f.slice(pkg.length + 1);
      if (!/^[A-Z][A-Za-z0-9_]+$/.test(rest) || seen.has(rest)) continue;
      seen.add(rest);
      goCalls.push({ kind: 'go function', module: pkg, name: rest });
    }
  }
  // Sequences are always matched on the full import set: the Go runtime baseline only affects
  // severity and wording in the File Analyzer (capSeverity.js), driven by one structural runtime
  // identity. Removing imports here let a planted or appended Go marker hide real API chains.
  return { ev: { ...ev, imports: ev.imports.concat(goCalls) }, baselineImports, xsys, goCalls };
}

/**
 * Go keeps string literals back to back without separators, so an API name
 * passed to NewProc("VirtualAllocEx") sits inside a longer run such as
 * "...VirtualAllocExWriteProcessMemory...". Find rule API names inside such
 * runs by greedy longest match against the rule names plus the Go standard
 * names (so OpenProcessToken is not read as OpenProcess). A match must not
 * start right after an upper-case letter unless the previous match ended there.
 */
function goConcatenatedApis(strings, rules) {
  const dict = new Set();
  for (const r of rules) for (const e of ruleApis(r)) {
    const { name } = parseApiEntry(e);
    if (!/^[A-Z][A-Za-z0-9_]{5,}$/.test(name)) continue;
    dict.add(name); dict.add(name + 'A'); dict.add(name + 'W'); dict.add(name + 'Ex'); dict.add(name + 'ExA'); dict.add(name + 'ExW');
  }
  for (const n of GO_STD_WIN_PROCS) if (/^[A-Z]/.test(n)) dict.add(n);
  for (const n of GO_WIN_RUNTIME_IMPORTS) if (/^[A-Z]/.test(n)) dict.add(n);
  const byPrefix = new Map();
  let maxLen = 0;
  for (const n of dict) {
    const k = n.slice(0, 3);
    if (!byPrefix.has(k)) byPrefix.set(k, []);
    byPrefix.get(k).push(n);
    if (n.length > maxLen) maxLen = n.length;
  }
  for (const list of byPrefix.values()) list.sort((a, b) => b.length - a.length);
  const found = new Set();
  for (const str of strings) {
    if (str.length < 12) continue;
    let lastEnd = -1;
    for (let i = 0; i + 6 <= str.length; i++) {
      const c = str.charCodeAt(i);
      if (c < 65 || c > 90) continue;
      if (i > 0 && i !== lastEnd) { const p = str.charCodeAt(i - 1); if (p >= 65 && p <= 90) continue; }
      const list = byPrefix.get(str.slice(i, i + 3));
      if (!list) continue;
      for (const n of list) {
        if (!str.startsWith(n, i)) continue;
        found.add(n);
        i += n.length - 1;
        lastEnd = i + 1;
        break;
      }
    }
  }
  return [...found];
}

/**
 * @param {{ xrefBudgetMs?: number }} [opts] time budget for the shell-string cross-references:
 *   default 5 s for files under 20 MB (2 s above); 0 = no budget ("Compute now")
 */
export async function analyzeWinCapabilities(bytes, opts = {}) {
  if (!(bytes instanceof Uint8Array)) return { error: 'Expected a Uint8Array.' };
  const res = analyzeWinCapabilitiesSync(bytes, await exportDb());
  const budget = opts.xrefBudgetMs != null ? Number(opts.xrefBudgetMs) : xrefBudgetFor(bytes.length);
  if (!res.error) await addShellXrefs(bytes, res, budget);
  return res;
}

/** Default cross-reference budget for a file of this size (ms). */
export const xrefBudgetFor = (size) => (size < 20 * 1024 * 1024 ? 5000 : 2000);

/**
 * Same severity rule as the File Analyzer: rules explained by the proven runtime go to the runtime-baseline
 * section, not the findings (capabilities keeps every match). Re-run after cross-references arrive.
 */
function applySeverity(res) {
  const sev = capabilityFindings({ winCaps: res, runtimeProof: res.runtimeProof, shellXrefs: res.shellXrefs, xrefStatus: res.xrefStatus });
  const st = sev.status;
  res.runtimeStatus = st;
  // one level and one step count for a sequence in every place: the severity model's risk, required steps
  for (const c of res.capabilities) {
    // risk is separate from the rule's prevalence signal (signal stays as the rule computed it)
    c.risk = sev.risk ? sev.risk[c.id] || null : null;
    if (c.kind === 'sequence') {
      const req = (c.steps || []).filter((x) => x.required !== false);
      c.requiredSteps = `${req.filter((x) => x.present).length}/${req.length}`;
      c.optionalPresent = (c.steps || []).filter((x) => x.required === false && x.present).length;
    }
  }
  const counted = res.capabilities.filter((c) => st[c.id] !== 'explained');
  res.suspiciousApis = flattenWindows(counted);
  res.summary = buildSummary(counted, res._ev || { imports: [], strings: [] });
  res.runtimeBaseline = sev.runtime ? {
    label: sev.runtime.label, evidence: sev.runtime.evidence, setAside: sev.setAside,
    explained: res.capabilities.filter((c) => st[c.id] === 'explained').map((c) => ({ id: c.id, capability: c.capability, evidence: (c.evidence || []).map((e) => e.name) })),
    unverified: Object.entries(sev.unverified || {}).map(([id, u]) => ({ id, capability: u.capability, reason: u.reason, addresses: u.addresses, text: unverifiedText(u) })),
  } : null;
}

// kept for callers that read the old constant: the default budget for small files
export const XREF_BUDGET_MS = 5000;

/** Severity rule (e): who references the runtime shell literal (only when a runtime baseline applies and a shell rule fired). */
async function addShellXrefs(bytes, res, budget = XREF_BUDGET_MS) {
  const needles = shellNeedles({ winCaps: res, runtimeProof: res.runtimeProof });
  if (!needles.length) return;
  const t0 = Date.now();
  let out = null;
  try {
    const dm = await import('../disasm/index.js');
    // the scan stops itself at deadlineMs; the race only guards engine loading
    const job = dm.stringReferences(bytes, budget > 0 ? { needles, maxRefs: 200, deadlineMs: budget } : { needles, maxRefs: 200 });
    out = budget > 0 ? await Promise.race([job, new Promise((ok) => setTimeout(() => ok('timeout'), budget + 1500))]) : await job;
  } catch { out = null; }
  const ms = Date.now() - t0;
  res.xrefBudgetMs = budget;
  if (out === 'timeout') res.xrefStatus = 'timeout';
  else if (!out || out.ok === false) res.xrefStatus = 'error';
  else {
    res.xrefStatus = out.truncated && out.reason === 'time budget' ? 'timeout' : 'ok';
    let stdRefs = null;
    try { const pe = parsePE(bytes); const addrs = (out.results || []).flatMap((x) => (x.refs || []).map((f) => f.address)); stdRefs = res.runtimeProof && res.runtimeProof.id === 'rust' ? stdPanicRefsByFunction(bytes, pe, addrs) : null; } catch { stdRefs = null; }
    res.shellXrefs = summarizeXrefs(out, stdRefs);
  }
  res.xrefMs = ms;
  applySeverity(res);
}

/**
 * Synchronous form of analyzeWinCapabilities (same rules and result shape) for
 * callers that cannot await, e.g. binary_capabilities. Without `db` the module
 * names of string-only evidence are unknown; nothing else changes.
 */
export function analyzeWinCapabilitiesSync(bytes, db = null) {
  if (!(bytes instanceof Uint8Array)) return { error: 'Expected a Uint8Array.' };
  const ev0 = collectPEEvidence(bytes);
  if (ev0.error) return { error: ev0.error };
  // one validated runtime identity (structural proof, shared with the File Analyzer); markers alone never count
  let runtimeProof = null;
  try { runtimeProof = proveRuntime(bytes, ev0.pe) || null; } catch { runtimeProof = null; }
  let go = { isGo: false };
  if (!ev0.isDotNet) { try { go = goEvidence(bytes); } catch (e) { ev0.warnings.push('Go analysis failed: ' + e.message); } }
  if (go.isGo && !(runtimeProof && runtimeProof.id === 'go')) {
    ev0.warnings.push('Go build markers found, but no valid Go function table resolves into the code: treated as a ' + (runtimeProof ? runtimeProof.label : 'native') + ' program, no Go baseline applied.');
    go = { isGo: false };
  }
  let ev = ev0;
  const options = { exportDb: db };
  let goRuntime = null;
  if (go.isGo) {
    const adj = goAdjust(ev0, go);
    ev = adj.ev;
    if (!adj.xsys) ev = { ...ev, strings: ev.strings.concat(goConcatenatedApis(ev.strings, WINDOWS_RULES)) };
    options.dropStringKeys = GO_STD_PROC_KEYS;
    options.dropAllApiStrings = adj.xsys;
    options.droppedStrings = new Set();
    goRuntime = { goVersion: go.goVersion, mainPath: go.mainPath, source: go.source, packageCount: go.packages.size, functionCount: go.functions.length,
      userPackages: go.userPackages, deps: go.deps, baselineImports: adj.baselineImports, xSysWindows: adj.xsys, directCalls: adj.goCalls.map((c) => c.name), droppedStringApis: [], summary: goSummaryLines(go) };
    for (const w of go.warnings) ev0.warnings.push(w);
  }
  const { capabilities, sequences } = matchWindowsRules(ev, options);
  if (go.isGo) {
    goRuntime.droppedStringApis = [...options.droppedStrings].sort();
    for (const g of matchGoRules(go, 'windows')) {
      capabilities.push({ id: g.id, kind: 'go', capability: g.capability, category: g.category, technique: g.technique, signal: g.signal, ruleSignal: g.signal, rateSignal: null, maxSignal: null,
        benignRate: null, note: g.note, refs: [], confidence: 'high', evidence: g.evidence.map((e) => ({ kind: e.kind, module: null, name: e.value })), missing: [] });
    }
  }
  if (!db) ev0.warnings.push('WinAPI export data could not be loaded; module names of string evidence are unknown.');
  if (ev0.isDotNet) ev0.warnings.push('.NET assembly: platform-invoke targets appear only as strings (weaker evidence).');
  // same severity rule as the File Analyzer: rules explained by the proven runtime are reported in the
  // runtime-baseline section, not as findings (capabilities keeps every match for the view)
  const res = { format: 'pe', capabilities, sequences, runtimeProof, goRuntime, warnings: ev0.warnings };
  Object.defineProperty(res, '_ev', { value: { imports: ev0.imports, strings: ev0.strings, ordinals: ev0.ordinals }, enumerable: false });
  applySeverity(res);
  return res;
}

// ---------------------------------------------------------------------------
// Flat suspicious API list (same shape for PE, ELF and Mach-O)
// entry: { module, name, kind, capability, capabilityId, signal, technique, confidence }
// ---------------------------------------------------------------------------
// One row per API function (module + name + evidence kind); a function that
// supports several capabilities lists all of them in `capabilities`, and the row
// takes the strongest signal.
function mergeRows(rows) {
  const byKey = new Map();
  for (const r of rows) {
    const k = (r.module || '').toLowerCase() + '|' + r.name + '|' + r.kind;
    if (!byKey.has(k)) {
      byKey.set(k, { module: r.module, name: r.name, kind: r.kind, capability: r.capability, capabilityId: r.capabilityId, signal: r.signal, technique: r.technique, confidence: r.confidence, benignRate: r.benignRate ?? null, capabilities: [] });
    }
    const e = byKey.get(k);
    if (!e.capabilities.some((c) => c.id === r.capabilityId)) e.capabilities.push({ id: r.capabilityId, capability: r.capability, signal: r.signal, technique: r.technique, benignRate: r.benignRate ?? null });
    if (SIGNAL_RANK[r.signal] < SIGNAL_RANK[e.signal]) Object.assign(e, { capability: r.capability, capabilityId: r.capabilityId, signal: r.signal, technique: r.technique, confidence: r.confidence, benignRate: r.benignRate ?? null });
    else if (!e.technique && r.technique && r.signal === e.signal) e.technique = r.technique;
  }
  return [...byKey.values()].sort((a, b) => SIGNAL_RANK[a.signal] - SIGNAL_RANK[b.signal] || (KIND_RANK[a.kind] ?? 9) - (KIND_RANK[b.kind] ?? 9)
    || String(a.module || '').localeCompare(String(b.module || '')) || a.name.localeCompare(b.name));
}

function flattenWindows(caps) {
  const rows = [];
  for (const c of caps) {
    for (const e of c.evidence) {
      if (e.indicator) continue; // indicator phrase, not an API
      if (c.kind === 'go') continue; // Go package / function evidence, not a Windows API
      // a function seen only as a string is capped at medium
      const signal = e.kind === 'string' ? capSignal(c.signal, 'medium') : c.signal;
      rows.push({ module: e.module || null, name: e.name, kind: e.kind, capability: c.capability, capabilityId: c.id, signal, technique: c.technique, confidence: c.confidence, benignRate: c.benignRate ?? null });
    }
  }
  return mergeRows(rows);
}

// Signal of the shared ELF / Mach-O rules (capabilityTables.js has no signal field).
export const UNIX_LOW_SIGNAL = new Set(['network', 'process_exec', 'file_system', 'dynamic_loading', 'crypto', 'daemonize', 'privilege_change', 'anti_debug_sysctl']);

function flattenUnix(caps) {
  const rows = [];
  for (const c of caps || []) {
    for (const e of c.evidence || []) {
      if (e.kind !== 'import' && e.kind !== 'linked symbol' && e.kind !== 'Go function') continue;
      const signal = c.signal || (UNIX_LOW_SIGNAL.has(c.id) ? 'low' : 'high');
      rows.push({ module: null, name: e.value, kind: e.kind, capability: c.capability, capabilityId: c.id, signal, technique: c.technique || null, confidence: 'high', benignRate: null });
    }
  }
  return mergeRows(rows);
}

function sniffFormat(bytes) {
  if (bytes.length >= 2 && bytes[0] === 0x4d && bytes[1] === 0x5a) return 'pe';
  if (bytes.length >= 4 && bytes[0] === 0x7f && bytes[1] === 0x45 && bytes[2] === 0x4c && bytes[3] === 0x46) return 'elf';
  if (bytes.length >= 4) {
    const m = (bytes[0] << 24 | bytes[1] << 16 | bytes[2] << 8 | bytes[3]) >>> 0;
    if ([0xfeedface, 0xcefaedfe, 0xfeedfacf, 0xcffaedfe, 0xcafebabe, 0xcafebabf].includes(m)) return 'macho';
  }
  return 'unknown';
}

/**
 * Flat list of suspicious API functions for PE (WINDOWS_RULES), ELF and Mach-O
 * (the existing ELF / macOS capability rules).
 * -> { format, apis: [{ module, name, kind, capability, capabilityId, signal, technique, confidence }], warnings }
 */
export async function listSuspiciousApis(bytes) {
  if (!(bytes instanceof Uint8Array)) return { error: 'Expected a Uint8Array.' };
  const fmt = sniffFormat(bytes);
  if (fmt === 'pe') {
    const r = await analyzeWinCapabilities(bytes);
    if (r.error) return { error: r.error };
    return { format: 'pe', apis: r.suspiciousApis, warnings: r.warnings };
  }
  if (fmt === 'elf') {
    const { analyzeELFDeep } = await import('./elfDeep.js');
    const r = await analyzeELFDeep(bytes);
    if (r.error) return { error: r.error };
    return { format: 'elf', apis: flattenUnix(r.capabilities), warnings: r.warnings || [] };
  }
  if (fmt === 'macho') {
    const { analyzeMachODeep } = await import('./machoDeep.js');
    const r = await analyzeMachODeep(bytes);
    if (r.error) return { error: r.error };
    return { format: 'macho', apis: flattenUnix(r.capabilities), warnings: r.warnings || [] };
  }
  return { error: 'Not a PE, ELF or Mach-O file.' };
}

// ---------------------------------------------------------------------------
// Text reports
// ---------------------------------------------------------------------------
function evText(e) {
  const what = e.kind === 'ordinal' ? 'ordinal #' + e.ordinal : e.kind;
  return (e.module ? e.module + '!' : '') + e.name + ' [' + what + ']';
}

function signalNote(c) {
  const base = c.rateSignal || c.ruleSignal;
  const parts = [];
  if (c.companionMissing) parts.push('signal capped at ' + c.signal + ' (' + c.companion.role.toLowerCase() + ': not found)');
  else if (c.ceilingApplied) parts.push('signal ' + c.signal + ': common functionality; meaningful only in combination');
  else if (c.kind === 'sequence' && c.risk && c.risk !== 'info') parts.push(c.risk === 'high' ? 'risk High: complete sequence, also referenced as text or the file is packed' : 'risk Medium: complete sequence backed by imports only');
  else if (c.signal !== base && SIGNAL_RANK[c.signal] < SIGNAL_RANK[base]) parts.push('signal raised to ' + c.signal + ' (complete sequence backed by imports)');
  else if (c.signal !== base && c.kind === 'sequence' && c.steps.some((x) => !x.present)) parts.push('signal capped at ' + c.signal + ' (incomplete sequence)');
  else if (c.signal !== base) parts.push('signal capped at ' + c.signal + ' (no import evidence)');
  return parts.length ? '; ' + parts.join('; ') : '';
}

function fmtCap(L, c) {
  const tech = c.technique ? c.technique.id + ' ' + c.technique.name : 'no single ATT&CK technique';
  const riskTxt = c.risk ? `  [risk: ${c.risk.charAt(0).toUpperCase()}${c.risk.slice(1)}]` : '';
  L.push(`${c.capability}${c.kind === 'sequence' ? ' (' + (c.requiredSteps || c.completeness) + ' required steps' + (c.optionalPresent ? `, ${c.optionalPresent} optional` : '') + ')' : ''}${riskTxt}  [confidence: ${c.confidence}]`);
  L.push(`    id: ${c.id}   category: ${c.category}   ATT&CK: ${tech}`);
  if (c.kind === 'sequence') {
    for (const s of c.steps) {
      L.push(`    ${s.present ? '+' : '-'} ${s.role}${s.required ? ' (required)' : ''}: ${s.present ? s.evidence.map(evText).join(', ') : 'missing (' + s.alternatives.join(' / ') + ')'}`);
    }
  } else {
    L.push('    evidence: ' + c.evidence.map(evText).join(', '));
  }
  if (c.companion) L.push(`    ${c.companion.present ? '+' : '-'} ${c.companion.role} (needed for high signal): ${c.companion.present ? c.companion.evidence.map(evText).join(', ') : 'not found'}`);
  if (c.benignRate !== null && c.benignRate !== undefined) L.push(`    seen in ${c.benignRate}% of ordinary software (${BENIGN_CORPUS_SIZE} clean native PE files)${signalNote(c)}`);
  if (c.note) L.push('    note: ' + c.note);
  if (c.refs && c.refs.length) L.push('    references: ' + c.refs.map((r) => r.url).join(' '));
}

const SIGNAL_SECTIONS = [
  ['high', 'High-signal (rare in ordinary software)'],
  ['medium', 'Medium-signal (seen in 2% to 15% of ordinary software, or string evidence only)'],
  ['low', 'Low-signal (common in ordinary software)']
];

export function formatWinCapabilities(res) {
  const L = [];
  L.push('PE Capabilities (Windows API behaviour)');
  L.push('='.repeat(60));
  const s = res.summary;
  L.push(`Imports examined: ${s.importsExamined}   delay-load: ${s.delayImportsExamined}   resolved ordinals: ${s.ordinalImportsResolved}   strings: ${s.stringsExamined}`);
  const seqRisk = (res.capabilities || []).filter((c) => c.kind === 'sequence' && c.risk && c.risk !== 'info');
  const riskCount = ['high', 'medium', 'low'].map((k) => [k, seqRisk.filter((c) => c.risk === k).length]).filter(([, n]) => n).map(([k, n]) => `${n} ${k.charAt(0).toUpperCase()}${k.slice(1)}`).join(', ');
  L.push(`Findings: ${s.total} (${s.highSignal} high-signal, ${s.mediumSignal} medium-signal, ${s.lowSignal} low-signal; ${s.sequences} behavior sequences${riskCount ? `, risk ${riskCount}` : ''})`);
  L.push('Signal: high = seen in under 2% of ordinary software and backed by imports, or a complete import-backed sequence; medium = 2% to under 15%, string evidence only, or an incomplete sequence; low = 15% or more.');
  L.push(`ATT&CK techniques: ${s.techniques.length ? s.techniques.join(', ') : 'none'}`);
  L.push('Evidence: import / delay-import / ordinal = in the import tables; string = name or indicator found in the file (may be resolved at run time, weaker).');
  const g = res.goRuntime;
  const rb = res.runtimeBaseline;
  if (g || rb) {
    L.push('');
    L.push(g ? 'Go runtime baseline (low signal, not behaviour)' : `Runtime baseline: ${rb.label} (low signal, not behaviour)`);
    L.push('-'.repeat(60));
  }
  if (rb) {
    L.push(`Runtime proven by: ${rb.evidence}`);
    L.push(`Explained by ${rb.label} (matched only by the runtime's own imports, not counted as findings): ` + (rb.explained.length ? rb.explained.map((c) => `${c.capability} [${c.id}: ${[...new Set(c.evidence)].join(', ')}]`).join('; ') : '(none)'));
    L.push('Imports set aside as runtime baseline: ' + (rb.setAside.length ? rb.setAside.join(', ') : '(none)'));
    for (const u of rb.unverified || []) L.push(`Unverified: ${u.capability} [${u.id}] - ${u.text}`);
  }
  if (g) {
    for (const x of g.summary) L.push(x);
    L.push('Every Go Windows program imports these for the runtime (scheduler, stack unwinding, exception handling, timers); they do not count as evidence on their own: ' + (g.baselineImports.length ? [...new Set(g.baselineImports.map((i) => i.name))].join(', ') : '(none)'));
    L.push('API names the Go runtime imports or the standard library resolves by name (present as strings in every Go program that links the package), excluded from string evidence: ' + (g.droppedStringApis.length ? g.droppedStringApis.join(', ') : '(none)'));
    if (g.xSysWindows) L.push('golang.org/x/sys/windows is linked: its procedure table names about a thousand APIs, so string-only API evidence is ignored and its linked functions are used as direct-call evidence' + (g.directCalls.length ? ': ' + g.directCalls.join(', ') : ' (none matched the rules)') + '.');
  }
  L.push('');
  const st = res.runtimeStatus || {};
  const shown = res.capabilities.filter((c) => st[c.id] !== 'explained');
  const seqs = shown.filter((c) => c.kind === 'sequence');
  L.push('Behaviour sequences');
  L.push('-'.repeat(60));
  if (!seqs.length) L.push('None matched.');
  for (const c of seqs) fmtCap(L, c);
  for (const [sig, title] of SIGNAL_SECTIONS) {
    const rows = shown.filter((c) => c.kind !== 'sequence' && c.signal === sig);
    L.push('');
    L.push(title + ' capabilities');
    L.push('-'.repeat(60));
    if (!rows.length) L.push('None matched.');
    for (const c of rows) fmtCap(L, c);
  }
  if (res.warnings && res.warnings.length) {
    L.push('');
    L.push('Warnings');
    L.push('-'.repeat(60));
    for (const w of res.warnings) L.push('  ' + w);
  }
  return L.join('\n');
}

export async function winCapabilitiesReport(input) {
  let bytes;
  try { bytes = toBytes(input); } catch (e) { return 'Error: could not decode input bytes: ' + e.message; }
  if (!bytes.length) return 'Error: no input bytes supplied.';
  try {
    const r = await analyzeWinCapabilities(bytes);
    if (r.error) return 'Error: ' + r.error;
    return formatWinCapabilities(r);
  } catch (e) {
    return 'Error: ' + e.message;
  }
}

export function formatSuspiciousApis(res) {
  const L = [];
  L.push('Suspicious API Functions');
  L.push('='.repeat(60));
  L.push(`Format: ${res.format.toUpperCase()}   entries: ${res.apis.length} (${res.apis.filter((a) => a.signal === 'high').length} high-signal, ${res.apis.filter((a) => a.signal === 'medium').length} medium-signal, ${res.apis.filter((a) => a.signal === 'low').length} low-signal)`);
  L.push('');
  if (!res.apis.length) L.push('No flagged API functions.');
  for (const [sig, title] of SIGNAL_SECTIONS) {
    const rows = res.apis.filter((a) => a.signal === sig);
    if (!rows.length) continue;
    L.push(title);
    L.push('-'.repeat(60));
    for (const a of rows) {
      L.push(`  ${(a.module ? a.module + '!' : '') + a.name}  [${a.kind}]  ${a.capabilities.map((c) => c.capability + (c.technique ? ' (' + c.technique.id + ')' : '') + (c.signal !== sig ? ' [' + c.signal + ']' : '')).join('; ')}`);
    }
    L.push('');
  }
  if (res.warnings && res.warnings.length) {
    L.push('Warnings');
    L.push('-'.repeat(60));
    for (const w of res.warnings) L.push('  ' + w);
  }
  return trimEndSet(L.join('\n'), '\n');
}

export async function suspiciousApisReport(input) {
  let bytes;
  try { bytes = toBytes(input); } catch (e) { return 'Error: could not decode input bytes: ' + e.message; }
  if (!bytes.length) return 'Error: no input bytes supplied.';
  try {
    const r = await listSuspiciousApis(bytes);
    if (r.error) return 'Error: ' + r.error;
    return formatSuspiciousApis(r);
  } catch (e) {
    return 'Error: ' + e.message;
  }
}

export const OPS = [
  { id: 'pe_capabilities', name: 'PE Capabilities (Windows API behaviour)', category: 'binary_analysis', func: winCapabilitiesReport, params: [] },
  { id: 'suspicious_apis', name: 'Suspicious API Functions', category: 'binary_analysis', func: suspiciousApisReport, params: [] }
];
