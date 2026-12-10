// Analyzer registry (data part). Each entry says which files it applies to and
// how to obtain its structured result from a sibling module. The module is
// loaded lazily; a missing or broken module simply hides the analyzer. The
// renderers live in ../analyzers.jsx (keyed by id) with a generic fallback.
//
// ctx = { ident, family, exe: 'pe'|'elf'|'macho'|null, dotnet, size, name }
// slow: run in a separate worker after the fast results, cancellable (see runAnalyzer in core.js).
// progress: the entry point accepts (bytes, { onProgress({ phase, fraction }) }).

const isExe = (c) => !!c.exe;
const notMedia = (c) => !['image', 'audio', 'video', 'font'].includes(c.family) && !c.compressedContainer;

export const ANALYZERS = [
  { id: 'peDeep', title: 'PE details', modules: ['binary/peDeep.js'], fns: ['analyzePEDeep'], applies: (c) => c.exe === 'pe', families: ['executable'], label: 'PE resources, version info, manifest, TLS, debug, load config' },
  { id: 'authenticode', title: 'Signature', modules: ['binary/authenticode.js'], fns: ['parseAuthenticode'], applies: (c) => c.exe === 'pe', families: ['executable'], label: 'Authenticode signatures' },
  { id: 'dotnet', title: '.NET', modules: ['binary/dotnetMeta.js'], fns: ['parseDotnet'], applies: (c) => c.exe === 'pe' && c.dotnet, families: ['executable'], label: '.NET metadata' },
  { id: 'elfDeep', title: 'ELF details', modules: ['binary/elfDeep.js'], fns: ['analyzeELFDeep'], applies: (c) => c.exe === 'elf', families: ['executable'], label: 'ELF security, symbols, dynamic section' },
  { id: 'machoDeep', title: 'Mach-O details', modules: ['binary/machoDeep.js'], fns: ['analyzeMachODeep'], applies: (c) => c.exe === 'macho', families: ['executable'], label: 'Mach-O load commands and code signature' },
  { id: 'goInfo', title: 'Go', modules: ['binary/goInfo.js'], fns: ['goBuildInfo', 'analyzeGo', 'parseGoInfo'], applies: isExe, families: ['executable'], label: 'Go build info' },
  { id: 'pyinstaller', title: 'PyInstaller', modules: ['binary/pyinstaller.js'], fns: ['pyinstallerArchive', 'parsePyInstaller', 'analyzePyInstaller'], applies: isExe, families: ['executable'], label: 'PyInstaller archives' },
  { id: 'rust', title: 'Rust', modules: ['binary/rustInfo.js'], fns: ['rustMetadata'], applies: isExe, families: ['executable'], label: 'Rust crate metadata' },
  { id: 'driver', title: 'Driver', modules: ['binary/driverTriage.js'], fns: ['analyzeDriver'], applies: (c) => c.exe === 'pe', families: ['executable'], label: 'Windows kernel driver triage' },
  { id: 'apiHash', title: 'API hashes', modules: ['binary/apiHash.js'], fns: ['resolveApiHashes'], applies: (c) => c.exe === 'pe', families: ['executable', 'data'], label: 'API hash resolution' },
  { id: 'syscalls', title: 'Direct syscalls', modules: ['binary/syscallScan.js'], fns: ['scanDirectSyscalls'], applies: (c) => c.exe === 'pe', families: ['executable'], label: 'direct system call sites' },
  { id: 'iocs', title: 'Indicators', modules: ['binary/iocScan.js'], fns: ['extractIocs'], applies: notMedia, families: ['executable', 'script', 'text', 'document', 'email', 'shortcut', 'data'], label: 'indicators' },
  { id: 'xor', title: 'Encoded content', modules: ['binary/xorSearch.js'], fns: ['searchEncoded'], slow: true, progress: true, applies: (c) => notMedia(c) && !['text', 'script', 'certificate'].includes(c.family), families: ['executable', 'data'], label: 'XOR / ROL encoded payloads' },
  { id: 'crypto', title: 'Crypto constants', modules: ['binary/cryptoConstants.js'], fns: ['scanCryptoConstants'], slow: true, applies: (c) => isExe(c) || c.family === 'unknown' || c.family === 'data', families: ['executable'], label: 'cryptographic constants' },
  { id: 'lnk', title: 'Shortcut', modules: ['docs/lnk.js'], fns: ['parseLnk'], applies: (c) => /shortcut \(LNK\)|\bLNK\b/i.test(c.ident.type || ''), families: ['shortcut'], label: 'Windows shortcuts' },
  { id: 'pdf', title: 'PDF', modules: ['docs/pdf.js'], fns: ['analyzePdf'], applies: (c) => /^PDF/i.test(c.ident.type || ''), families: ['document'], label: 'PDF' },
  { id: 'rtf', title: 'RTF', modules: ['docs/rtf.js'], fns: ['analyzeRtf'], applies: (c) => /Rich Text/i.test(c.ident.type || ''), families: ['document'], label: 'RTF' },
  { id: 'office', title: 'Office', modules: ['docs/officeTriage.js', 'docs/office.js'], fns: ['analyzeOfficeFile'], applies: (c) => (c.family === 'document' || /MSI|Installer/.test(c.ident.type || '')) && /OOXML|97-2003|OLE|Office|OpenDocument|Excel|Word|PowerPoint|compound|MSI|Installer/i.test(c.ident.type || ''), families: ['document'], label: 'Office documents and macros' },
  { id: 'email', title: 'Email', modules: ['docs/eml.js'], fns: ['parseEml'], applies: (c) => c.family === 'email' && !/MSG|Outlook/i.test(c.ident.type || ''), families: ['email'], label: 'email messages' },
  { id: 'msg', title: 'Outlook message', modules: ['docs/eml.js'], fns: ['parseMsg'], applies: (c) => /MSG|Outlook message/i.test(c.ident.type || ''), families: ['email'], label: 'Outlook MSG' },
  { id: 'onenote', title: 'OneNote', modules: ['docs/onenote.js'], fns: ['analyzeOneNote'], applies: (c) => /OneNote/i.test(c.ident.type || ''), families: ['document'], label: 'OneNote' },
  { id: 'containers', title: 'Container', modules: ['docs/containers.js', 'docs/container.js'], fns: ['analyzeContainer', 'listContainer', 'analyzeContainerFile'], applies: (c) => ['archive', 'disk'].includes(c.family) && !['zip', 'tar', 'gzip', 'zstd'].includes(c.containerKind) || /MSI|Installer|DEX|APK/.test(c.ident.type || ''), families: ['archive', 'disk'], label: 'ISO, CAB, RAR, 7z, MSI' },
  { id: 'script', title: 'Deobfuscation', modules: ['docs/scripts.js', 'docs/script.js', 'docs/scriptDeobf.js', 'docs/deobfuscate.js'], fns: ['deobfuscateScript', 'analyzeScript', 'deobfuscate'], applies: (c) => c.family === 'script' || /HTML/.test(c.ident.type || ''), families: ['script'], label: 'script de-obfuscation' },
];

export function applicableAnalyzers(ctx) {
  return ANALYZERS.filter((a) => { try { return a.applies(ctx); } catch { return false; } });
}
