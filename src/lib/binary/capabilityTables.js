/**
 * Capability tagging tables for ELF (Linux) and Mach-O (macOS) binaries.
 *
 * A rule fires when any of its evidence sources match:
 *   symbols         exact imported (or linked) function / data symbol names
 *   symbolPrefixes  name prefixes (Go / Rust package paths, API families)
 *   strings         case-sensitive substrings searched in printable strings
 *   libraries       substrings of needed shared-library / dylib names
 *
 * `technique` is a MITRE ATT&CK technique id only where the mapping from the
 * evidence to one technique is unambiguous; otherwise it is null and `note`
 * explains the ambiguity. Symbol names are compared without a leading
 * underscore (Mach-O C symbols) and without an ELF version suffix (@GLIBC_x).
 */

import { goBuildInfo, goSymbols } from './goInfo.js';

const T = (id, name) => ({ id, name });

const SHARED_PERSISTENCE = [
  {
    id: 'persistence_cron', capability: 'Persistence: cron', technique: T('T1053.003', 'Scheduled Task/Job: Cron'),
    strings: ['/etc/crontab', '/etc/cron.d', '/etc/cron.daily', '/etc/cron.hourly', '/var/spool/cron', 'crontab -']
  },
  {
    id: 'persistence_shell_profile', capability: 'Persistence: shell profile modification',
    technique: T('T1546.004', 'Event Triggered Execution: Unix Shell Configuration Modification'),
    strings: ['.bashrc', '.bash_profile', '.bash_login', '.zshrc', '.zprofile', '.zshenv', '/etc/profile', '/etc/zshrc', '/etc/bash.bashrc']
  },
  {
    id: 'persistence_ssh_keys', capability: 'Persistence: SSH authorized keys',
    technique: T('T1098.004', 'Account Manipulation: SSH Authorized Keys'),
    strings: ['.ssh/authorized_keys', 'authorized_keys2']
  }
];

const POSIX_NETWORK = ['socket', 'connect', 'bind', 'listen', 'accept', 'accept4', 'send', 'sendto', 'sendmsg', 'recv', 'recvfrom',
  'recvmsg', 'getaddrinfo', 'gethostbyname', 'gethostbyname_r', 'gethostbyname2', 'inet_addr', 'inet_pton', 'inet_aton', 'inet_ntoa',
  'inet_ntop', 'getsockopt', 'setsockopt', 'getpeername', 'getsockname', 'shutdown', 'curl_easy_init', 'curl_easy_perform', 'curl_easy_setopt'];
const POSIX_EXEC = ['execve', 'execv', 'execvp', 'execvpe', 'execl', 'execlp', 'execle', 'fexecve', 'execveat', 'posix_spawn', 'posix_spawnp',
  'fork', 'vfork', 'clone', 'clone3', 'system', 'popen', 'wordexp'];
const POSIX_PRIV = ['setuid', 'setgid', 'setreuid', 'setregid', 'setresuid', 'setresgid', 'seteuid', 'setegid', 'setfsuid', 'setfsgid',
  'capset', 'cap_set_proc', 'setgroups', 'initgroups'];
const POSIX_FS = ['open', 'open64', 'openat', 'openat64', 'creat', 'fopen', 'fopen64', 'unlink', 'unlinkat', 'remove', 'rename', 'renameat', 'renameat2',
  'chmod', 'fchmod', 'fchmodat', 'chown', 'fchown', 'lchown', 'fchownat', 'opendir', 'fdopendir', 'readdir', 'readdir64', 'scandir', 'mkdir', 'mkdirat',
  'rmdir', 'truncate', 'ftruncate', 'nftw', 'ftw', 'fts_open', 'symlink', 'symlinkat', 'link', 'linkat', 'utime', 'utimes', 'utimensat', 'futimens'];
const DYNLOAD = ['dlopen', 'dlsym', 'dlmopen', 'dlvsym'];
const SHELL_STRINGS = ['/bin/sh', '/bin/bash', '/bin/zsh', 'sh -c', 'bash -c', '/bin/busybox'];

export const LINUX_RULES = [
  {
    id: 'network', capability: 'Networking', technique: null,
    symbols: POSIX_NETWORK,
    symbolPrefixes: ['net.Dial', 'net.Listen', 'net.(*Dialer)', 'net.(*Resolver)', 'net/http.', 'syscall.Socket', 'syscall.Connect', 'syscall.Bind', 'std::net::'],
    libraries: ['libcurl', 'libresolv'],
    note: 'Network socket / resolver / HTTP client functions.'
  },
  {
    id: 'process_exec', capability: 'Process execution', technique: null,
    symbols: POSIX_EXEC,
    symbolPrefixes: ['os/exec.', 'os.StartProcess', 'syscall.forkExec', 'syscall.Exec', 'std::process::Command'],
    note: 'Creates or replaces processes.'
  },
  {
    id: 'shell_exec', capability: 'Shell command execution', technique: T('T1059.004', 'Command and Scripting Interpreter: Unix Shell'),
    symbols: ['system', 'popen'],
    strings: ['/bin/sh -c', 'sh -c ', 'bash -c ', '/bin/bash -c', '/bin/busybox sh'],
    note: 'system() and popen() run their argument through /bin/sh -c.'
  },
  {
    id: 'ptrace', capability: 'ptrace usage', technique: null,
    symbols: ['ptrace'], symbolPrefixes: ['syscall.PtraceAttach', 'syscall.PtracePoke', 'syscall.Ptrace'],
    note: 'ptrace is used both for injection into other processes (T1055.008) and for self-tracing anti-debug (T1622); the call arguments decide which.'
  },
  {
    id: 'process_memory_injection', capability: 'Process memory access / injection', technique: T('T1055', 'Process Injection'),
    symbols: ['process_vm_writev', 'process_vm_readv'], strings: ['/proc/%d/mem', '/proc/%s/mem', '/proc/%u/mem', '/proc/%i/mem', '/proc/%d/maps'],
    note: 'Reads or writes the memory of another process.'
  },
  {
    id: 'anti_debug', capability: 'Anti-debugging (tracer detection)', technique: T('T1622', 'Debugger Evasion'),
    strings: ['TracerPid'],
    note: 'Reads TracerPid from /proc/<pid>/status to detect an attached debugger.'
  },
  ...SHARED_PERSISTENCE,
  {
    id: 'persistence_systemd', capability: 'Persistence: systemd service', technique: T('T1543.002', 'Create or Modify System Process: Systemd Service'),
    strings: ['/etc/systemd/system', '/lib/systemd/system', '/usr/lib/systemd/system', '.config/systemd/user', 'systemctl enable', 'ExecStart=']
  },
  {
    id: 'persistence_rc', capability: 'Persistence: RC / init scripts', technique: T('T1037.004', 'Boot or Logon Initialization Scripts: RC Scripts'),
    strings: ['/etc/rc.local', '/etc/init.d/', '/etc/rc.d/', '/etc/inittab', 'update-rc.d', 'chkconfig --add']
  },
  {
    id: 'ld_preload', capability: 'Dynamic linker hijacking (LD_PRELOAD)', technique: T('T1574.006', 'Hijack Execution Flow: Dynamic Linker Hijacking'),
    strings: ['/etc/ld.so.preload', 'LD_PRELOAD'],
    note: 'Note: the dynamic loader itself and some C libraries contain the LD_PRELOAD string; treat a lone string hit in a statically linked binary as weak.'
  },
  {
    id: 'privilege_change', capability: 'Privilege / identity change', technique: null,
    symbols: POSIX_PRIV, symbolPrefixes: ['syscall.Setuid', 'syscall.Setgid', 'syscall.Setresuid', 'syscall.Setreuid'],
    note: 'Changes user / group identity or capabilities.'
  },
  {
    id: 'credential_files', capability: 'Shadow password file access', technique: T('T1003.008', 'OS Credential Dumping: /etc/passwd and /etc/shadow'),
    strings: ['/etc/shadow', '/etc/gshadow']
  },
  {
    id: 'file_system', capability: 'File system access', technique: null,
    symbols: POSIX_FS, symbolPrefixes: ['os.OpenFile', 'os.Remove', 'os.Rename', 'os.Chmod', 'os.ReadDir', 'std::fs::']
  },
  {
    id: 'crypto', capability: 'Cryptographic library use', technique: null,
    symbolPrefixes: ['EVP_', 'AES_', 'RSA_', 'SSL_', 'TLS_', 'mbedtls_', 'crypto_box', 'crypto_secretbox', 'crypto_sign', 'gcry_', 'nettle_', 'gnutls_', 'wc_',
      'crypto/aes.', 'crypto/cipher.', 'crypto/rsa.', 'crypto/tls.', 'crypto/ecdsa.', 'golang.org/x/crypto/'],
    libraries: ['libcrypto', 'libssl', 'libgcrypt', 'libsodium', 'libmbedcrypto', 'libmbedtls', 'libnettle', 'libgnutls', 'libwolfssl']
  },
  {
    id: 'kernel_module', capability: 'Kernel module loading', technique: T('T1547.006', 'Boot or Logon Autostart Execution: Kernel Modules and Extensions'),
    symbols: ['init_module', 'finit_module', 'delete_module'], strings: ['insmod ', 'modprobe ', '/sbin/insmod', '/sbin/modprobe'],
    libraries: ['libkmod']
  },
  {
    id: 'packet_capture', capability: 'Packet capture', technique: T('T1040', 'Network Sniffing'),
    symbolPrefixes: ['pcap_', 'github.com/google/gopacket/pcap.'], libraries: ['libpcap']
  },
  {
    id: 'raw_socket', capability: 'Raw sockets / packet crafting', technique: null,
    symbolPrefixes: ['libnet_', 'golang.org/x/net/ipv4.NewRawConn', 'golang.org/x/net/bpf.', 'github.com/google/gopacket'],
    libraries: ['libnet.so'],
    note: 'SOCK_RAW / AF_PACKET use through plain socket() cannot be seen from imports alone.'
  },
  {
    id: 'dynamic_loading', capability: 'Dynamic code loading', technique: null, symbols: DYNLOAD
  },
  {
    id: 'fileless_exec', capability: 'In-memory (fileless) execution primitives', technique: null,
    symbols: ['memfd_create', 'fexecve', 'execveat'],
    note: 'memfd_create + fexecve allows running a program that never touches disk.'
  },
  {
    id: 'daemonize', capability: 'Daemonization', technique: null, symbols: ['daemon', 'setsid']
  }
];

export const MACOS_RULES = [
  {
    id: 'network', capability: 'Networking', technique: null,
    symbols: [...POSIX_NETWORK, 'CFSocketCreate', 'CFStreamCreatePairWithSocketToHost', 'CFReadStreamCreateWithFTPURL', 'CFHTTPMessageCreateRequest',
      'nw_connection_create', 'nw_endpoint_create_host', 'SCNetworkReachabilityCreateWithName',
      'OBJC_CLASS_$_NSURLSession', 'OBJC_CLASS_$_NSURLConnection', 'OBJC_CLASS_$_NSURLRequest', 'OBJC_CLASS_$_NSMutableURLRequest'],
    symbolPrefixes: ['net.Dial', 'net/http.'],
    libraries: ['CFNetwork.framework', 'Network.framework', 'libcurl']
  },
  {
    id: 'process_exec', capability: 'Process execution', technique: null,
    symbols: [...POSIX_EXEC, 'OBJC_CLASS_$_NSTask', 'OBJC_CLASS_$_NSWorkspace', 'LSOpenCFURLRef', 'LSOpenURLsWithRole', 'LSOpenApplication'],
    symbolPrefixes: ['os/exec.']
  },
  {
    id: 'shell_exec', capability: 'Shell command execution', technique: T('T1059.004', 'Command and Scripting Interpreter: Unix Shell'),
    symbols: ['system', 'popen'], strings: ['/bin/sh -c', 'sh -c ', 'bash -c ', '/bin/zsh -c'],
    note: 'system() and popen() run their argument through /bin/sh -c.'
  },
  {
    id: 'osascript', capability: 'AppleScript execution', technique: T('T1059.002', 'Command and Scripting Interpreter: AppleScript'),
    symbols: ['OBJC_CLASS_$_NSAppleScript', 'OSAExecute', 'OSACompileExecute'], strings: ['/usr/bin/osascript', 'osascript -e']
  },
  {
    id: 'task_injection', capability: 'Task port access / process injection', technique: T('T1055', 'Process Injection'),
    symbols: ['task_for_pid', 'mach_vm_write', 'vm_write', 'thread_create_running', 'mach_vm_protect', 'thread_set_state', 'mach_inject', 'processor_set_tasks'],
    note: 'Obtains another task port and writes its memory or threads.'
  },
  {
    id: 'keychain', capability: 'Keychain access', technique: T('T1555.001', 'Credentials from Password Stores: Keychain'),
    symbols: ['SecKeychainFindGenericPassword', 'SecKeychainFindInternetPassword', 'SecKeychainItemCopyContent', 'SecKeychainItemCopyAttributesAndData',
      'SecKeychainCopyDefault', 'SecKeychainOpen', 'SecKeychainUnlock', 'SecItemCopyMatching', 'SecKeychainSearchCreateFromAttributes'],
    strings: ['login.keychain', 'security find-generic-password', 'security dump-keychain']
  },
  {
    id: 'input_capture', capability: 'Keyboard / input capture (event taps, HID)', technique: T('T1056.001', 'Input Capture: Keylogging'),
    symbols: ['CGEventTapCreate', 'CGEventTapCreateForPSN', 'CGEventTapCreateForPid', 'IOHIDManagerCreate', 'IOHIDManagerRegisterInputValueCallback',
      'IOHIDDeviceRegisterInputReportCallback'],
    strings: ['addGlobalMonitorForEventsMatchingMask:handler:']
  },
  {
    id: 'screen_capture', capability: 'Screen capture', technique: T('T1113', 'Screen Capture'),
    symbols: ['CGWindowListCreateImage', 'CGWindowListCreateImageFromArray', 'CGDisplayCreateImage', 'CGDisplayCreateImageForRect', 'CGDisplayStreamCreate',
      'CGDisplayStreamCreateWithDispatchQueue', 'OBJC_CLASS_$_SCStream', 'OBJC_CLASS_$_SCScreenshotManager', 'OBJC_CLASS_$_AVCaptureScreenInput'],
    strings: ['/usr/sbin/screencapture']
  },
  {
    id: 'clipboard', capability: 'Clipboard access', technique: T('T1115', 'Clipboard Data'),
    symbols: ['OBJC_CLASS_$_NSPasteboard', 'PasteboardCreate', 'PasteboardCopyItemFlavorData'], strings: ['/usr/bin/pbpaste']
  },
  {
    id: 'persistence_launch_agent', capability: 'Persistence: launch agent', technique: T('T1543.001', 'Create or Modify System Process: Launch Agent'),
    strings: ['Library/LaunchAgents', '/LaunchAgents/']
  },
  {
    id: 'persistence_launch_daemon', capability: 'Persistence: launch daemon', technique: T('T1543.004', 'Create or Modify System Process: Launch Daemon'),
    strings: ['/Library/LaunchDaemons']
  },
  {
    id: 'persistence_login_item', capability: 'Persistence: login item', technique: T('T1547.015', 'Boot or Logon Autostart Execution: Login Items'),
    symbols: ['SMLoginItemSetEnabled', 'LSSharedFileListInsertItemURL', 'OBJC_CLASS_$_SMAppService'], strings: ['com.apple.loginitems']
  },
  ...SHARED_PERSISTENCE,
  {
    id: 'privilege_prompt', capability: 'Elevated execution with prompt', technique: T('T1548.004', 'Abuse Elevation Control Mechanism: Elevated Execution with Prompt'),
    symbols: ['AuthorizationExecuteWithPrivileges']
  },
  {
    id: 'privilege_change', capability: 'Privilege / identity change', technique: null, symbols: POSIX_PRIV
  },
  {
    id: 'dynamic_loading', capability: 'Dynamic code loading', technique: null,
    symbols: [...DYNLOAD, 'NSAddImage', 'NSBundle', 'OBJC_CLASS_$_NSBundle', 'CFBundleLoadExecutable']
  },
  {
    id: 'reflective_loading', capability: 'In-memory Mach-O loading', technique: T('T1620', 'Reflective Code Loading'),
    symbols: ['NSCreateObjectFileImageFromMemory', 'NSLinkModule']
  },
  {
    id: 'anti_debug_ptrace', capability: 'Anti-debugging (ptrace PT_DENY_ATTACH)', technique: T('T1622', 'Debugger Evasion'),
    symbols: ['ptrace'],
    note: 'On macOS ptrace is almost only used with PT_DENY_ATTACH to block debuggers.'
  },
  {
    id: 'anti_debug_sysctl', capability: 'Process inspection via sysctl (possible debugger check)', technique: null,
    symbols: ['sysctl', 'sysctlbyname', 'sysctlnametomib'],
    note: 'sysctl(KERN_PROC) exposes the P_TRACED flag used for debugger detection, but sysctl has many benign uses.'
  },
  {
    id: 'gatekeeper_bypass', capability: 'Quarantine attribute removal', technique: T('T1553.001', 'Subvert Trust Controls: Gatekeeper Bypass'),
    strings: ['com.apple.quarantine'],
    note: 'Reference to the quarantine extended attribute (removal disables Gatekeeper checks).'
  },
  {
    id: 'kext', capability: 'Kernel extension loading', technique: T('T1547.006', 'Boot or Logon Autostart Execution: Kernel Modules and Extensions'),
    symbols: ['KextManagerLoadKextWithURL', 'KextManagerLoadKextWithIdentifier'], strings: ['/sbin/kextload', 'kextload ']
  },
  {
    id: 'file_system', capability: 'File system access', technique: null,
    symbols: [...POSIX_FS, 'OBJC_CLASS_$_NSFileManager', 'copyfile', 'removefile']
  },
  {
    id: 'crypto', capability: 'Cryptographic library use', technique: null,
    symbols: ['CCCrypt', 'CCCryptorCreate', 'CCCryptorCreateWithMode', 'CCHmac', 'CC_SHA256', 'CC_MD5', 'SecKeyCreateEncryptedData', 'SecKeyCreateRandomKey',
      'SecKeyCreateSignature', 'SecTrustEvaluateWithError'],
    symbolPrefixes: ['EVP_', 'SSL_', 'mbedtls_', 'crypto_box'],
    libraries: ['libcrypto', 'libssl', 'libsodium', 'CryptoKit.framework']
  },
  {
    id: 'av_capture', capability: 'Camera / microphone capture', technique: null,
    symbols: ['OBJC_CLASS_$_AVCaptureDevice', 'OBJC_CLASS_$_AVCaptureSession', 'AudioQueueNewInput', 'AudioUnitInitialize'],
    note: 'Audio (T1123) and video (T1125) capture cannot be told apart from the class reference alone.'
  }
];

function normSym(name) {
  let n = String(name || '');
  const at = n.indexOf('@');
  if (at > 0) n = n.slice(0, at);
  return n;
}

/**
 * Match rules against evidence.
 * evidence = { imports: [names], linked: [names], strings: [strings], libraries: [names] }
 * Returns [{ id, capability, technique, note, evidence: [{ kind, value }] }] ordered as the rules.
 */
export function matchCapabilities(rules, evidence) {
  const imports = new Set((evidence.imports || []).map(normSym));
  const linked = new Set((evidence.linked || []).map(normSym));
  const importList = [...imports];
  const linkedList = [...linked];
  const strings = evidence.strings || [];
  const joined = strings.join('\n');
  const libs = evidence.libraries || [];
  const out = [];
  for (const rule of rules) {
    const ev = [];
    const seen = new Set();
    const add = (kind, value) => { const k = kind + '\u0000' + value; if (!seen.has(k)) { seen.add(k); ev.push({ kind, value }); } };
    for (const s of rule.symbols || []) {
      if (imports.has(s)) add('import', s);
      else if (linked.has(s)) add('linked symbol', s);
    }
    for (const p of rule.symbolPrefixes || []) {
      for (const s of importList) if (s.startsWith(p)) add('import', s);
      for (const s of linkedList) if (s.startsWith(p)) add('linked symbol', s);
    }
    for (const lib of rule.libraries || []) {
      for (const l of libs) if (l.includes(lib)) add('library', l);
    }
    for (const pat of rule.strings || []) {
      if (joined.indexOf(pat) < 0) continue;
      for (const s of strings) if (s.includes(pat)) add('string', s);
    }
    if (ev.length) out.push({ id: rule.id, capability: rule.capability, technique: rule.technique, note: rule.note || null, evidence: ev });
  }
  return out;
}

/**
 * Printable ASCII runs (0x20..0x7e) of at least `min` characters. Fast path
 * used for capability tagging on large binaries; returns every run (no cap).
 */
export function asciiStrings(bytes, min = 5) {
  const out = [];
  let start = -1;
  const n = bytes.length;
  for (let i = 0; i <= n; i++) {
    const c = i < n ? bytes[i] : 0;
    if (c >= 0x20 && c <= 0x7e) { if (start < 0) start = i; continue; }
    if (start >= 0 && i - start >= min) {
      let s = '';
      for (let k = start; k < i; k += 0x2000) s += String.fromCharCode.apply(null, bytes.subarray(k, Math.min(i, k + 0x2000)));
      out.push(s);
    }
    start = -1;
  }
  return out;
}

// ---------------------------------------------------------------------------
// Go binaries
// ---------------------------------------------------------------------------
// Go programs are statically linked: the import table (Windows) or the dynamic
// symbol table (Linux / macOS) only shows what the runtime needs, and a
// stripped binary has no symbol table at all. The pclntab, which the runtime
// needs for stack traces and garbage collection, keeps every linked function
// name even after stripping, and the linker drops unreachable functions, so a
// package or function name in pclntab means the code is linked in.

/** Package path of a Go function name: net/http.(*Client).Do -> net/http. */
export function goPackageOf(name) {
  let n = String(name || '');
  if (n.startsWith('type:')) return null;
  const br = n.indexOf('[');
  if (br > 0) n = n.slice(0, br);
  const sl = n.lastIndexOf('/');
  const dot = n.indexOf('.', sl + 1);
  if (dot <= 0) return null;
  return n.slice(0, dot);
}

const GO_STD_ROOTS = new Set(['archive', 'bufio', 'bytes', 'cmp', 'compress', 'container', 'context', 'crypto', 'database', 'debug', 'embed', 'encoding',
  'errors', 'expvar', 'flag', 'fmt', 'go', 'hash', 'html', 'image', 'index', 'internal', 'io', 'iter', 'log', 'maps', 'math', 'mime', 'net', 'os', 'path',
  'plugin', 'reflect', 'regexp', 'runtime', 'slices', 'sort', 'strconv', 'strings', 'structs', 'sync', 'syscall', 'testing', 'text', 'time', 'unicode',
  'unique', 'unsafe', 'vendor', 'weak']);
/** True for standard-library packages (including vendored golang.org/x copies). */
export function isGoStdPackage(pkg) {
  if (!pkg) return false;
  if (pkg.startsWith('vendor/')) return true;
  if (pkg.includes('.')) return false; // module paths have a dot in the first element
  return GO_STD_ROOTS.has(pkg.split('/')[0]);
}

function hasBytes(bytes, str, limit = bytes.length) {
  const a = str.charCodeAt(0);
  const n = str.length;
  outer: for (let i = bytes.indexOf(a); i >= 0 && i + n <= limit; i = bytes.indexOf(a, i + 1)) {
    for (let k = 1; k < n; k++) if (bytes[i + k] !== str.charCodeAt(k)) continue outer;
    return true;
  }
  return false;
}

/**
 * Go detection and evidence: build info, pclntab function names and the
 * package list. Returns { isGo: false } for other binaries.
 * -> { isGo, goVersion, mainPath, deps: [{ path, version }], functions: [names],
 *      packages: Map(pkg -> function count), userPackages: [pkg], stripped?, source, warnings }
 */
export function goEvidence(bytes) {
  const out = { isGo: false, goVersion: null, mainPath: null, deps: [], functions: [], packages: new Map(), userPackages: [], warnings: [] };
  if (!(bytes instanceof Uint8Array) || bytes.length < 64) return out;
  let bi = null;
  try { bi = goBuildInfo(bytes); } catch (e) { out.warnings.push('Go build info: ' + e.message); }
  const blob = bi && bi.blobs.find((b) => b.goVersion) || (bi && bi.blobs[0]) || null;
  const marker = !!blob || hasBytes(bytes, 'runtime.goexit') || hasBytes(bytes, 'go:buildid') || hasBytes(bytes, 'Go build ID: "');
  if (!marker) return out;
  let syms = null;
  try { syms = goSymbols(bytes); } catch (e) { out.warnings.push('Go pclntab: ' + e.message); }
  const fnSet = new Set();
  if (syms) for (const t of syms.tables) for (const f of t.functions) if (f.name) fnSet.add(f.name);
  if (!blob && !fnSet.size) return out;
  out.isGo = true;
  if (blob) {
    out.goVersion = blob.goVersion || null;
    out.mainPath = (blob.main && blob.main.path) || blob.path || null;
    out.deps = (blob.deps || []).map((d) => ({ path: d.path, version: d.version }));
  }
  out.functions = [...fnSet];
  for (const f of out.functions) {
    const p = goPackageOf(f);
    if (p) out.packages.set(p, (out.packages.get(p) || 0) + 1);
  }
  out.userPackages = [...out.packages.keys()].filter((p) => p !== 'main' && !isGoStdPackage(p) && !p.startsWith('go:') && !p.startsWith('type:')).sort();
  out.source = fnSet.size ? 'pclntab (' + fnSet.size + ' functions)' : 'build info only (no pclntab found)';
  if (!fnSet.size) out.warnings.push('Go build info found but no pclntab could be parsed; package-level capabilities come from the module list only.');
  return out;
}

// Package / function rules for Go binaries. `packages` match a package path
// exactly or as a parent (crypto/aes matches crypto/aes and crypto/aes/...);
// `funcs` match a function-name prefix. `os` limits a rule to one platform.
// `signal` follows winCapabilities (low = common in ordinary software).
export const GO_RULES = [
  { id: 'go_http_client', capability: 'HTTP client (Go net/http)', category: 'network', signal: 'low', technique: null,
    funcs: ['net/http.(*Client).Do', 'net/http.(*Client).do', 'net/http.Get', 'net/http.Post', 'net/http.(*Client).Get', 'net/http.(*Client).Post', 'net/http.NewRequest'],
    note: 'Outbound HTTP(S) requests. The destination and purpose come from strings or configuration; HTTP C2 (T1071.001) is one possible use among many.' },
  { id: 'go_http_server', capability: 'HTTP server (Go net/http)', category: 'network', signal: 'low', technique: null,
    funcs: ['net/http.ListenAndServe', 'net/http.(*Server).Serve', 'net/http.(*Server).ListenAndServe', 'net/http.Serve'] },
  { id: 'go_net_dial', capability: 'Outbound network connections (Go net)', category: 'network', signal: 'low', technique: null,
    funcs: ['net.Dial', 'net.DialTimeout', 'net.(*Dialer).Dial', 'net.DialTCP', 'net.DialUDP', 'net.DialIP'] },
  { id: 'go_net_listen', capability: 'Network listener (Go net)', category: 'network', signal: 'low', technique: null,
    funcs: ['net.Listen', 'net.(*ListenConfig).Listen', 'net.ListenTCP', 'net.ListenUDP', 'net.ListenPacket', 'net.ListenIP'] },
  { id: 'go_raw_socket', capability: 'Raw IP sockets / packet crafting (Go)', category: 'network', signal: 'medium', technique: null,
    funcs: ['net.ListenIP', 'net.DialIP', 'golang.org/x/net/ipv4.NewRawConn', 'golang.org/x/net/icmp.ListenPacket'], packages: ['github.com/google/gopacket'] },
  { id: 'go_exec', capability: 'Process execution (Go os/exec / os.StartProcess)', category: 'execution', signal: 'low', technique: null,
    packages: ['os/exec'], funcs: ['os.StartProcess', 'syscall.StartProcess', 'syscall.ForkExec', 'syscall.Exec'],
    note: 'Starts other programs. Which program (a shell, an installer, a helper) has to come from the strings.' },
  { id: 'go_tls', capability: 'TLS (Go crypto/tls)', category: 'crypto', signal: 'low', technique: null, packages: ['crypto/tls'],
    note: 'net/http links crypto/tls for HTTPS, so this is expected whenever the HTTP client or server is present.' },
  { id: 'go_crypto', capability: 'Encryption primitives (Go crypto)', category: 'crypto', signal: 'low', technique: null,
    packages: ['crypto/aes', 'crypto/cipher', 'crypto/des', 'crypto/rc4', 'crypto/rsa', 'crypto/ecdh', 'golang.org/x/crypto/chacha20', 'golang.org/x/crypto/chacha20poly1305',
      'golang.org/x/crypto/nacl', 'golang.org/x/crypto/salsa20', 'golang.org/x/crypto/blowfish', 'golang.org/x/crypto/twofish'],
    note: 'TLS links AES-GCM and RSA as well; on its own this says nothing about file encryption.' },
  { id: 'go_archive', capability: 'Archive creation / extraction (Go archive/*)', category: 'collection', signal: 'low', technique: null, packages: ['archive/zip', 'archive/tar'] },
  { id: 'go_user', capability: 'Current user / account lookup (Go os/user)', category: 'discovery', signal: 'low', technique: T('T1033', 'System Owner/User Discovery'),
    funcs: ['os/user.Current', 'os/user.Lookup', 'os/user.LookupId', 'os/user.current', 'os/user.lookupUser'] },
  { id: 'go_smtp', capability: 'Mail sending (Go net/smtp)', category: 'network', signal: 'medium', technique: null, packages: ['net/smtp'] },
  { id: 'go_ssh', capability: 'SSH client or server (golang.org/x/crypto/ssh)', category: 'network', signal: 'medium', technique: null, packages: ['golang.org/x/crypto/ssh'] },
  { id: 'go_proxy', capability: 'Proxy / tunnelling library', category: 'network', signal: 'medium', technique: null,
    packages: ['golang.org/x/net/proxy', 'github.com/armon/go-socks5', 'github.com/things-go/go-socks5', 'github.com/hashicorp/yamux', 'github.com/xtaci/kcp-go', 'github.com/xtaci/smux'] },
  { id: 'go_websocket', capability: 'WebSocket client or server', category: 'network', signal: 'low', technique: null,
    packages: ['github.com/gorilla/websocket', 'nhooyr.io/websocket', 'golang.org/x/net/websocket', 'github.com/coder/websocket'] },
  { id: 'go_screenshot', capability: 'Screen capture library', category: 'collection', signal: 'high', technique: T('T1113', 'Screen Capture'),
    packages: ['github.com/kbinani/screenshot', 'github.com/vova616/screenshot'] },
  { id: 'go_clipboard', capability: 'Clipboard library', category: 'collection', signal: 'medium', technique: T('T1115', 'Clipboard Data'),
    packages: ['github.com/atotto/clipboard', 'golang.design/x/clipboard'] },
  { id: 'go_keyboard', capability: 'Keyboard hook library', category: 'collection', signal: 'high', technique: T('T1056.001', 'Input Capture: Keylogging'),
    packages: ['github.com/moutend/go-hook', 'github.com/kindlyfire/go-keylogger', 'github.com/robotn/gohook', 'github.com/MarinX/keylogger'] },
  { id: 'go_privilege', capability: 'Privilege / identity change (Go syscall)', category: 'privilege', signal: 'low', technique: null, os: 'unix',
    funcs: ['syscall.Setuid', 'syscall.Setgid', 'syscall.Setresuid', 'syscall.Setreuid', 'golang.org/x/sys/unix.Setuid', 'golang.org/x/sys/unix.Setresuid'] },
  { id: 'go_pcap', capability: 'Packet capture (gopacket / pcap)', category: 'collection', signal: 'medium', technique: T('T1040', 'Network Sniffing'),
    packages: ['github.com/google/gopacket/pcap', 'github.com/google/gopacket/afpacket', 'github.com/packetcap/go-pcap'] },
  { id: 'go_ptrace', capability: 'ptrace (Go syscall)', category: 'injection', signal: 'medium', technique: null, os: 'unix',
    funcs: ['syscall.PtraceAttach', 'syscall.PtracePokeData', 'syscall.PtracePokeText', 'syscall.PtraceSetRegs', 'golang.org/x/sys/unix.PtraceAttach', 'golang.org/x/sys/unix.PtracePokeData'] },
  { id: 'go_win_registry_write', capability: 'Registry modification (golang.org/x/sys/windows/registry)', category: 'persistence', signal: 'medium', technique: T('T1112', 'Modify Registry'), os: 'windows',
    funcs: ['golang.org/x/sys/windows/registry.CreateKey', 'golang.org/x/sys/windows/registry.DeleteKey', 'golang.org/x/sys/windows/registry.Key.Set', 'golang.org/x/sys/windows/registry.Key.setValue',
      'golang.org/x/sys/windows/registry.Key.DeleteValue'] },
  { id: 'go_win_registry', capability: 'Registry access (golang.org/x/sys/windows/registry)', category: 'discovery', signal: 'low', technique: null, os: 'windows',
    packages: ['golang.org/x/sys/windows/registry'], note: 'The standard library reads the registry on its own (time zones, MIME types); only the golang.org/x/sys package is counted here.' },
  { id: 'go_win_service_create', capability: 'Windows service creation (golang.org/x/sys/windows/svc/mgr)', category: 'persistence', signal: 'medium', technique: T('T1543.003', 'Create or Modify System Process: Windows Service'), os: 'windows',
    funcs: ['golang.org/x/sys/windows/svc/mgr.(*Mgr).CreateService'] },
  { id: 'go_win_service', capability: 'Runs as a Windows service (golang.org/x/sys/windows/svc)', category: 'execution', signal: 'low', technique: null, os: 'windows',
    funcs: ['golang.org/x/sys/windows/svc.Run', 'golang.org/x/sys/windows/svc/debug.Run'] },
  { id: 'go_win_remote_process', capability: 'Cross-process memory / thread primitives (golang.org/x/sys/windows)', category: 'injection', signal: 'high', technique: null, os: 'windows',
    funcs: ['golang.org/x/sys/windows.VirtualAllocEx', 'golang.org/x/sys/windows.WriteProcessMemory', 'golang.org/x/sys/windows.CreateRemoteThread', 'golang.org/x/sys/windows.QueueUserAPC',
      'golang.org/x/sys/windows.NtCreateThreadEx', 'golang.org/x/sys/windows.VirtualProtectEx', 'golang.org/x/sys/windows.ReadProcessMemory'],
    note: 'Direct calls linked from golang.org/x/sys/windows. Allocation, write and remote thread together form the classic injection chain (T1055); each alone has debugger and tooling uses.' },
  { id: 'go_win_lazy_dll', capability: 'Windows API calls by name at run time (NewLazyDLL / NewProc)', category: 'loading', signal: 'low', technique: null, os: 'windows',
    funcs: ['golang.org/x/sys/windows.NewLazyDLL', 'golang.org/x/sys/windows.(*LazyDLL).NewProc', 'golang.org/x/sys/windows.LoadDLL', 'syscall.(*LazyDLL).NewProc'],
    note: 'Common in Go code that calls APIs the standard library does not wrap. The API names are then plain strings; the string evidence in the Windows rules shows which ones.' }
];

function goPackageMatch(pkgs, want) {
  const out = [];
  for (const [p, n] of pkgs) if (p === want || p.startsWith(want + '/')) out.push([p, n]);
  return out;
}

/**
 * Match GO_RULES against goEvidence() output. os = 'windows' | 'linux' | 'macos'.
 * -> [{ id, capability, category, signal, technique, note, evidence: [{ kind, value }] }]
 */
export function matchGoRules(go, os) {
  if (!go || !go.isGo) return [];
  const out = [];
  const depPaths = (go.deps || []).map((d) => d.path);
  for (const r of GO_RULES) {
    if (r.os === 'windows' && os !== 'windows') continue;
    if (r.os === 'unix' && os === 'windows') continue;
    const ev = [];
    const seen = new Set();
    const add = (kind, value) => { const k = kind + '|' + value; if (!seen.has(k)) { seen.add(k); ev.push({ kind, value }); } };
    const fnHits = [];
    for (const f of r.funcs || []) for (const n of go.functions) if (n.startsWith(f) && !fnHits.includes(n)) fnHits.push(n);
    if (fnHits.length <= 8) for (const n of fnHits) add('Go function', n);
    else add('Go functions', fnHits.length + ' functions: ' + fnHits.join(', '));
    for (const want of r.packages || []) {
      for (const [p, n] of goPackageMatch(go.packages, want)) add('Go package', p + ' (' + n + ' linked function' + (n === 1 ? '' : 's') + ')');
      if (!go.functions.length) for (const d of depPaths) if (d === want || d.startsWith(want + '/')) add('Go module (build info)', d);
    }
    if (ev.length) out.push({ id: r.id, capability: r.capability, category: r.category, signal: r.signal, technique: r.technique || null, note: r.note || null, evidence: ev });
  }
  return out;
}

// Imports every Go Windows binary carries because of the runtime (scheduler,
// stack unwinding, signal emulation, timers, I/O completion ports). They say
// nothing about what the program does. Collected from Go 1.10 to 1.26 builds.
export const GO_WIN_RUNTIME_IMPORTS = ['AddDllDirectory', 'AddVectoredContinueHandler', 'AddVectoredExceptionHandler', 'CloseHandle', 'CreateEventA', 'CreateFileA',
  'CreateIoCompletionPort', 'CreateThread', 'CreateWaitableTimerA', 'CreateWaitableTimerExW', 'DuplicateHandle', 'ExitProcess', 'FreeEnvironmentStringsW', 'GetConsoleMode',
  'GetCurrentThreadId', 'GetEnvironmentStringsW', 'GetErrorMode', 'GetProcAddress', 'GetProcessAffinityMask', 'GetQueuedCompletionStatus', 'GetQueuedCompletionStatusEx',
  'GetStdHandle', 'GetSystemDirectoryA', 'GetSystemInfo', 'GetSystemTimeAsFileTime', 'GetThreadContext', 'LoadLibraryA', 'LoadLibraryExA', 'LoadLibraryExW', 'LoadLibraryW',
  'NtWaitForSingleObject', 'PostQueuedCompletionStatus', 'QueryPerformanceCounter', 'QueryPerformanceFrequency', 'RaiseFailFastException', 'ResumeThread', 'RtlGetCurrentPeb',
  'RtlGetNtVersionNumbers', 'RtlLookupFunctionEntry', 'RtlVirtualUnwind', 'SetConsoleCtrlHandler', 'SetErrorMode', 'SetEvent', 'SetProcessPriorityBoost', 'SetThreadContext',
  'SetThreadPriority', 'SetUnhandledExceptionFilter', 'SetWaitableTimer', 'SuspendThread', 'SwitchToThread', 'TlsAlloc', 'VirtualAlloc', 'VirtualFree', 'VirtualQuery',
  'WaitForMultipleObjects', 'WaitForSingleObject', 'WerGetFlags', 'WerSetFlags', 'WriteConsoleW', 'WriteFile', 'timeBeginPeriod', 'timeEndPeriod', 'NtCreateWaitCompletionPacket',
  'NtAssociateWaitCompletionPacket', 'NtCancelWaitCompletionPacket', 'ProcessPrng', 'SystemFunction036'];

// API names the Go standard library (syscall, internal/syscall/windows and
// its registry package, runtime) resolves by name. They are present as
// strings in Go Windows binaries whether or not the program uses them, so
// they are not behaviour evidence on their own.
export const GO_STD_WIN_PROCS = ['AcceptEx', 'AdjustTokenPrivileges', 'CancelIo', 'CancelIoEx', 'CertAddCertificateContextToStore', 'CertCloseStore', 'CertCreateCertificateContext',
  'CertEnumCertificatesInStore', 'CertFreeCertificateChain', 'CertFreeCertificateContext', 'CertGetCertificateChain', 'CertOpenStore', 'CertOpenSystemStoreW',
  'CertVerifyCertificateChainPolicy', 'CloseHandle', 'CommandLineToArgvW', 'ConvertSidToStringSidW', 'ConvertStringSidToSidW', 'CopySid', 'CreateDirectoryW',
  'CreateEnvironmentBlock', 'CreateEventW', 'CreateFileMappingW', 'CreateFileW', 'CreateHardLinkW', 'CreateIoCompletionPort', 'CreateNamedPipeW', 'CreatePipe',
  'CreateProcessAsUserW', 'CreateProcessW', 'CreateSymbolicLinkW', 'CreateToolhelp32Snapshot', 'CryptAcquireContextW', 'CryptGenRandom', 'CryptReleaseContext', 'DeleteFileW',
  'DeleteProcThreadAttributeList', 'DestroyEnvironmentBlock', 'DeviceIoControl', 'DnsNameCompare_W', 'DnsQuery_W', 'DnsRecordListFree', 'DuplicateHandle', 'DuplicateTokenEx',
  'ExitProcess', 'ExpandEnvironmentStringsW', 'FindClose', 'FindFirstFileW', 'FindNextFileW', 'FlushFileBuffers', 'FlushViewOfFile', 'FormatMessageW', 'FreeAddrInfoW',
  'FreeEnvironmentStringsW', 'FreeLibrary', 'GetACP', 'GetAcceptExSockaddrs', 'GetAdaptersAddresses', 'GetAdaptersInfo', 'GetAddrInfoW', 'GetCommandLineW', 'GetComputerNameExW',
  'GetComputerNameW', 'GetConsoleCP', 'GetConsoleMode', 'GetCurrentDirectoryW', 'GetCurrentProcess', 'GetCurrentProcessId', 'GetCurrentThread', 'GetEnvironmentStringsW',
  'GetEnvironmentVariableW', 'GetExitCodeProcess', 'GetFileAttributesExW', 'GetFileAttributesW', 'GetFileInformationByHandle', 'GetFileInformationByHandleEx', 'GetFileSizeEx',
  'GetFileType', 'GetFinalPathNameByHandleW', 'GetFullPathNameW', 'GetIfEntry', 'GetLastError', 'GetLengthSid', 'GetLongPathNameW', 'GetModuleFileNameW', 'GetModuleHandleW',
  'GetOverlappedResult', 'GetProcAddress', 'GetProcessMemoryInfo', 'GetProcessTimes', 'GetProfilesDirectoryW', 'GetQueuedCompletionStatus', 'GetShortPathNameW',
  'GetSidIdentifierAuthority', 'GetSidSubAuthority', 'GetSidSubAuthorityCount', 'GetStartupInfoW', 'GetStdHandle', 'GetSystemTimeAsFileTime', 'GetTempPath2W', 'GetTempPathW',
  'GetTimeZoneInformation', 'GetTokenInformation', 'GetUserNameExW', 'GetUserProfileDirectoryW', 'GetVersion', 'GetVolumeInformationByHandleW', 'GetVolumeNameForVolumeMountPointW',
  'ImpersonateLoggedOnUser', 'ImpersonateSelf', 'InitializeProcThreadAttributeList', 'IsValidSid', 'LoadLibraryW', 'LocalAlloc', 'LocalFree', 'LockFileEx', 'LogonUserW',
  'LookupAccountNameW', 'LookupAccountSidW', 'LookupPrivilegeValueW', 'MapViewOfFile', 'Module32FirstW', 'Module32NextW', 'MoveFileExW', 'MoveFileW', 'MultiByteToWideChar',
  'NetApiBufferFree', 'NetGetJoinInformation', 'NetShareAdd', 'NetShareDel', 'NetUserAdd', 'NetUserDel', 'NetUserGetInfo', 'NetUserGetLocalGroups', 'NtCreateFile', 'NtOpenFile',
  'NtQueryInformationFile', 'NtSetInformationFile', 'OpenProcess', 'OpenProcessToken', 'OpenSCManagerW', 'OpenServiceW', 'OpenThreadToken', 'PostQueuedCompletionStatus',
  'Process32FirstW', 'Process32NextW', 'ProcessPrng', 'QueryServiceStatus', 'ReOpenFile', 'ReadConsoleW', 'ReadDirectoryChangesW', 'ReadFile', 'RegCloseKey', 'RegCreateKeyExW',
  'RegDeleteKeyW', 'RegDeleteValueW', 'RegEnumKeyExW', 'RegEnumValueW', 'RegLoadMUIStringW', 'RegOpenKeyExW', 'RegQueryInfoKeyW', 'RegQueryValueExW', 'RegSetValueExW',
  'RemoveDirectoryW', 'RevertToSelf', 'RtlGetVersion', 'RtlIsDosDeviceName_U', 'RtlLookupFunctionEntry', 'RtlNtStatusToDosErrorNoTeb', 'RtlVirtualUnwind', 'SetCurrentDirectoryW',
  'SetEndOfFile', 'SetEntriesInAclW', 'SetEnvironmentVariableW', 'SetEvent', 'SetFileAttributesW', 'SetFileCompletionNotificationModes', 'SetFileInformationByHandle',
  'SetFilePointer', 'SetFileTime', 'SetHandleInformation', 'SetNamedSecurityInfoW', 'SetTokenInformation', 'TerminateProcess', 'TranslateNameW', 'TransmitFile', 'UnlockFileEx',
  'UnmapViewOfFile', 'UpdateProcThreadAttribute', 'VirtualLock', 'VirtualQuery', 'VirtualUnlock', 'WSACleanup', 'WSADuplicateSocketW', 'WSAEnumProtocolsW', 'WSAGetOverlappedResult',
  'WSAIoctl', 'WSARecv', 'WSARecvFrom', 'WSASend', 'WSASendTo', 'WSASocketW', 'WSAStartup', 'WaitForSingleObject', 'WriteConsoleW', 'WriteFile', 'bind', 'closesocket', 'connect',
  'gethostbyname', 'getpeername', 'getprotobyname', 'getservbyname', 'getsockname', 'getsockopt', 'listen', 'ntohs', 'setsockopt', 'shutdown', 'socket', 'GetSystemDirectoryW',
  'GetVersionExW', 'CreateFileA', 'LoadLibraryExW'];

/** Short description lines of a Go binary for reports. */
export function goSummaryLines(go) {
  if (!go || !go.isGo) return [];
  const L = [];
  L.push('Go binary: ' + (go.goVersion || 'version unknown') + (go.mainPath ? ', main module ' + go.mainPath : '') + '; evidence from ' + go.source + ', ' + go.packages.size + ' packages');
  if (go.userPackages.length) L.push('Non-standard packages: ' + go.userPackages.join(', '));
  return L;
}
