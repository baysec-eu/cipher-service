// File identification for the Binary view: what is this file, even when it is
// not an executable. Works on the real bytes (magic numbers confirmed by
// structural checks, container contents, text heuristics) and compares the
// result with the file extension.
//
// identifyFile(bytes, fileName) -> {
//   id, family, type, mime, extensions, detail, how, confidence, extension,
//   mismatch, doubleExtension?, bidiName?, secondary: [...], macros?, dotnet?,
//   container?, textEncoding?, language?, entries?, warnings? }
//   family: executable | document | archive | image | audio | video | script |
//           text | data | shortcut | email | disk | certificate | font |
//           database | unknown
//
// Performance: only bounded reads of the head and tail of the file, plus a few
// cheap linear passes driven by native indexOf (embedded executable scan, PDF
// keyword scan, JPEG marker walk). Never throws.

import { Gunzip, Unzlib, Inflate } from 'fflate';
import { Decompress as ZstdDecompress } from 'fzstd';
import { toBytes } from './binUtils.js';
import { trimEndChars, trimEndNulOrSpace } from '../util/trimEnd.js';

// ---------------------------------------------------------------------------
// byte helpers (all bounds-checked: out of range reads return 0 / '')
// ---------------------------------------------------------------------------
const u8 = (b, o) => (o >= 0 && o < b.length ? b[o] : 0);
const u16 = (b, o) => (o >= 0 && o + 2 <= b.length ? (b[o] | (b[o + 1] << 8)) >>> 0 : 0);
const u16be = (b, o) => (o >= 0 && o + 2 <= b.length ? ((b[o] << 8) | b[o + 1]) >>> 0 : 0);
const u32 = (b, o) => (o >= 0 && o + 4 <= b.length ? (b[o] | (b[o + 1] << 8) | (b[o + 2] << 16) | (b[o + 3] << 24)) >>> 0 : 0);
const u32be = (b, o) => (o >= 0 && o + 4 <= b.length ? ((b[o] << 24) | (b[o + 1] << 16) | (b[o + 2] << 8) | b[o + 3]) >>> 0 : 0);
// 64-bit little endian as a Number (exact up to 2^53, larger values become imprecise but still huge)
const u64 = (b, o) => u32(b, o) + u32(b, o + 4) * 4294967296;
const u64be = (b, o) => u32be(b, o) * 4294967296 + u32be(b, o + 4);
const hx = (n, pad = 0) => '0x' + (Number(n) >>> 0).toString(16).padStart(pad, '0');
const hxBig = (n) => '0x' + Math.max(0, Math.floor(Number(n) || 0)).toString(16);

function ascii(b, off, len) {
  let s = '';
  const end = Math.min(b.length, off + len);
  for (let i = Math.max(0, off); i < end; i++) s += String.fromCharCode(b[i]);
  return s;
}
function cstr(b, off, max = 256) {
  let s = '';
  for (let i = off; i < Math.min(b.length, off + max); i++) {
    if (b[i] === 0) break;
    s += String.fromCharCode(b[i]);
  }
  return s;
}
function startsWith(b, sig, off = 0) {
  if (off < 0 || b.length < off + sig.length) return false;
  for (let i = 0; i < sig.length; i++) if (sig[i] !== null && b[off + i] !== sig[i]) return false;
  return true;
}
const hasAscii = (b, s, off = 0) => {
  if (off < 0 || off + s.length > b.length) return false;
  for (let i = 0; i < s.length; i++) if (b[off + i] !== s.charCodeAt(i)) return false;
  return true;
};
const HEX_CACHE = new Map();
const bytesOf = (h) => {
  let v = HEX_CACHE.get(h);
  if (!v) { v = h.match(/../g).map((x) => parseInt(x, 16)); HEX_CACHE.set(h, v); }
  return v;
};

// indexOf of an ASCII needle using the native byte search for the first byte.
function indexOfAscii(b, needle, from = 0, to = b.length) {
  const n = needle.length;
  if (!n) return -1;
  const first = needle.charCodeAt(0);
  const end = Math.min(to, b.length) - n;
  let i = Math.max(0, from);
  while (i <= end) {
    i = b.indexOf(first, i);
    if (i < 0 || i > end) return -1;
    let j = 1;
    while (j < n && b[i + j] === needle.charCodeAt(j)) j++;
    if (j === n) return i;
    i++;
  }
  return -1;
}
function indexOfBytes(b, needle, from = 0, to = b.length) {
  const n = needle.length;
  const end = Math.min(to, b.length) - n;
  let i = Math.max(0, from);
  while (i <= end) {
    i = b.indexOf(needle[0], i);
    if (i < 0 || i > end) return -1;
    let j = 1;
    while (j < n && b[i + j] === needle[j]) j++;
    if (j === n) return i;
    i++;
  }
  return -1;
}
function lastIndexOfAscii(b, needle, from = b.length - needle.length, lowest = 0) {
  const n = needle.length;
  const first = needle.charCodeAt(0);
  for (let i = Math.min(from, b.length - n); i >= lowest; i--) {
    i = b.lastIndexOf(first, i);
    if (i < lowest) return -1;
    let j = 1;
    while (j < n && b[i + j] === needle.charCodeAt(j)) j++;
    if (j === n) return i;
  }
  return -1;
}
// UTF-16LE needle search inside a bounded window.
function indexOfUtf16(b, s, from = 0, to = b.length) {
  const bytes = [];
  for (const ch of s) bytes.push(ch.charCodeAt(0) & 0xff, ch.charCodeAt(0) >> 8);
  return indexOfBytes(b, bytes, from, to);
}

let CRC_TABLE = null;
function crc32(b, from = 0, to = b.length) {
  if (!CRC_TABLE) {
    CRC_TABLE = new Uint32Array(256);
    for (let n = 0; n < 256; n++) {
      let c = n;
      for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
      CRC_TABLE[n] = c >>> 0;
    }
  }
  let c = 0xffffffff;
  for (let i = Math.max(0, from); i < Math.min(to, b.length); i++) c = CRC_TABLE[(c ^ b[i]) & 0xff] ^ (c >>> 8);
  return (c ^ 0xffffffff) >>> 0;
}

const isPrintableName = (s) => s.length > 0 && /^[\x20-\x7e]+$/.test(s);
const isAllZero = (b, from, to) => {
  for (let i = from; i < to; i++) if (b[i] !== 0) return false;
  return true;
};
const fmtSize = (n) => (n >= 1048576 ? `${(n / 1048576).toFixed(1)} MB` : n >= 1024 ? `${(n / 1024).toFixed(1)} KB` : `${n} bytes`);

// Decompress only a small prefix of a compressed stream (enough to see what
// is inside). Returns a Uint8Array (possibly empty) and never throws.
function inflatePrefix(kind, b, inLimit = 65536, outLimit = 65536) {
  const chunks = [];
  let total = 0;
  const onData = (c) => {
    if (total < outLimit) { chunks.push(c); total += c.length; }
  };
  try {
    const input = b.subarray(0, Math.min(b.length, inLimit));
    if (kind === 'gzip') { const g = new Gunzip(); g.ondata = onData; g.push(input, input.length === b.length); }
    else if (kind === 'zlib') { const z = new Unzlib(); z.ondata = onData; z.push(input, input.length === b.length); }
    else if (kind === 'raw') { const z = new Inflate(); z.ondata = onData; z.push(input, input.length === b.length); }
    else if (kind === 'zstd') { const z = new ZstdDecompress(onData); z.push(input, input.length === b.length); }
  } catch { /* partial output is still useful */ }
  const out = new Uint8Array(Math.min(total, outLimit));
  let o = 0;
  for (const c of chunks) {
    if (o >= out.length) break;
    const take = Math.min(c.length, out.length - o);
    out.set(c.subarray(0, take), o);
    o += take;
  }
  return out;
}

// ---------------------------------------------------------------------------
// Type registry. One entry per distinct recognisable type; FILE_TYPES is
// derived from it. Detection code refers to entries by id.
// ---------------------------------------------------------------------------
const TYPES = {};
const CONTAINER_OF = {};
function def(id, family, type, mime, exts, container) {
  TYPES[id] = { id, family, type, mime, extensions: exts ? exts.split(' ') : [] };
  if (container) CONTAINER_OF[id] = container;
}
const PE_MIME = 'application/vnd.microsoft.portable-executable';
// executables and object code
def('pe', 'executable', 'Windows PE executable', PE_MIME, 'exe scr com cpl pif');
def('pe_dll', 'executable', 'Windows PE DLL', PE_MIME, 'dll ocx cpl sys drv ax pyd mui winmd ime acm tsp efi');
def('pe_driver', 'executable', 'Windows native image / driver', PE_MIME, 'sys exe dll drv');
def('pe_efi', 'executable', 'EFI image (PE)', PE_MIME, 'efi rom bin');
def('pe_dotnet', 'executable', '.NET assembly', PE_MIME, 'exe dll winmd');
def('ne', 'executable', '16-bit Windows executable (NE)', 'application/x-ms-ne-executable', 'exe dll drv fon scr cpl mod');
def('le', 'executable', 'Linear executable (LE / LX)', 'application/x-msdownload', 'exe vxd 386 dll');
def('mz', 'executable', 'DOS executable (MZ)', 'application/x-dosexec', 'exe com ovl');
def('pe-truncated', 'executable', 'Truncated PE', 'application/x-dosexec', 'exe dll sys');
def('mz-stub', 'executable', 'DOS MZ executable / truncated PE', 'application/x-dosexec', 'exe com');
def('te', 'executable', 'UEFI terse executable (TE)', 'application/octet-stream', 'efi te bin');
def('uefi_capsule', 'disk', 'UEFI capsule', 'application/octet-stream', 'cap bin');
def('uefi_fv', 'disk', 'UEFI firmware volume', 'application/octet-stream', 'fv fd bin rom');
def('elf', 'executable', 'ELF executable', 'application/x-executable', ' elf bin out axf prx');
def('elf_so', 'executable', 'ELF shared object', 'application/x-sharedlib', ' so elf bin');
def('elf_obj', 'executable', 'ELF relocatable object', 'application/x-object', 'o ko elf obj');
def('elf_core', 'data', 'ELF core dump', 'application/x-coredump', ' core elf');
def('macho', 'executable', 'Mach-O executable', 'application/x-mach-binary', ' dylib bundle o kext so');
def('macho_fat', 'executable', 'Mach-O universal binary', 'application/x-mach-binary', ' dylib bundle o a');
def('coff', 'executable', 'COFF object file', 'application/x-coff', 'obj o');
def('ar', 'archive', 'ar archive / static library', 'application/x-archive', 'a lib ar', 'ar');
def('ar_coff', 'archive', 'COFF library (static or import)', 'application/x-archive', 'lib a', 'ar');
def('deb', 'archive', 'Debian package', 'application/vnd.debian.binary-package', 'deb udeb ipk', 'ar');
def('java_class', 'executable', 'Java class file', 'application/java-vm', 'class');
def('dex', 'executable', 'Android DEX bytecode', 'application/vnd.android.dex', 'dex');
def('odex', 'executable', 'Android optimised DEX (ODEX)', 'application/octet-stream', 'odex dex');
def('cdex', 'executable', 'Android compact DEX', 'application/octet-stream', 'cdex dex');
def('vdex', 'executable', 'Android VDEX container', 'application/octet-stream', 'vdex');
def('oat', 'executable', 'Android OAT file', 'application/octet-stream', 'oat odex');
def('art', 'executable', 'Android ART image', 'application/octet-stream', 'art');
def('wasm', 'executable', 'WebAssembly module', 'application/wasm', 'wasm');
def('lua_bc', 'executable', 'Lua bytecode', 'application/x-lua-bytecode', 'luac lua out');
def('luajit_bc', 'executable', 'LuaJIT bytecode', 'application/x-lua-bytecode', 'luac lua');
def('pyc', 'executable', 'Python bytecode', 'application/x-python-code', 'pyc pyo');
def('dotnet_resources', 'data', '.NET resources file', 'application/octet-stream', 'resources');
def('tlb', 'data', 'COM type library', 'application/octet-stream', 'tlb olb');
def('pdb', 'data', 'Program database (debug symbols)', 'application/x-ms-pdb', 'pdb');
def('dyld_cache', 'executable', 'dyld shared cache', 'application/octet-stream', '');
def('linux_kernel_arm64', 'executable', 'Linux kernel image (ARM64)', 'application/octet-stream', ' img bin');
def('linux_kernel_x86', 'executable', 'Linux kernel image (x86 bzImage)', 'application/octet-stream', ' bin img');
def('dtb', 'data', 'Flattened device tree blob', 'application/octet-stream', 'dtb dtbo');
def('jimage', 'data', 'Java runtime image (jimage)', 'application/octet-stream', '');
def('jmod', 'archive', 'Java module (JMOD)', 'application/octet-stream', 'jmod', 'zip');
def('hlp', 'document', 'Windows Help file (HLP)', 'application/winhlp', 'hlp');
def('android_axml', 'data', 'Android binary XML', 'application/octet-stream', 'xml');
def('android_arsc', 'data', 'Android resource table', 'application/octet-stream', 'arsc');
def('codesign_blob', 'data', 'Apple code signature blob', 'application/octet-stream', '');
def('bomstore', 'data', 'Apple BOM store (asset catalog / bill of materials)', 'application/octet-stream', 'car bom');
def('nib', 'data', 'Apple NIB archive', 'application/octet-stream', 'nib');
def('asar', 'archive', 'Electron application archive (ASAR)', 'application/octet-stream', 'asar');
// boot, firmware, filesystems, disk images
def('mbr', 'disk', 'DOS/MBR boot sector', 'application/octet-stream', 'img bin mbr dd raw');
def('gpt', 'disk', 'GPT partitioned disk image', 'application/octet-stream', 'img bin dd raw');
def('fat', 'disk', 'FAT filesystem image', 'application/octet-stream', 'img ima dd raw vfd flp');
def('exfat', 'disk', 'exFAT filesystem image', 'application/octet-stream', 'img dd raw');
def('ntfs', 'disk', 'NTFS filesystem image', 'application/octet-stream', 'img dd raw ntfs');
def('bitlocker', 'disk', 'BitLocker encrypted volume', 'application/octet-stream', 'img dd raw bek');
def('ext', 'disk', 'ext2/3/4 filesystem image', 'application/octet-stream', 'img ext2 ext3 ext4 dd raw');
def('xfs', 'disk', 'XFS filesystem image', 'application/octet-stream', 'img dd raw');
def('btrfs', 'disk', 'Btrfs filesystem image', 'application/octet-stream', 'img dd raw');
def('hfsplus', 'disk', 'HFS+ filesystem image', 'application/octet-stream', 'img hfs dd raw dmg');
def('apfs', 'disk', 'APFS container', 'application/octet-stream', 'img apfs dd raw dmg');
def('iso', 'disk', 'ISO 9660 disc image', 'application/x-iso9660-image', 'iso img cdr', 'iso');
def('udf', 'disk', 'UDF disc image', 'application/x-iso9660-image', 'iso img udf', 'iso');
def('squashfs', 'disk', 'SquashFS filesystem', 'application/octet-stream', 'squashfs sqsh sfs img snap bin');
def('cramfs', 'disk', 'cramfs filesystem', 'application/octet-stream', 'cramfs img bin');
def('romfs', 'disk', 'romfs filesystem', 'application/octet-stream', 'romfs img bin');
def('jffs2', 'disk', 'JFFS2 filesystem', 'application/octet-stream', 'jffs2 img bin');
def('ubi', 'disk', 'UBI image', 'application/octet-stream', 'ubi img bin');
def('ubifs', 'disk', 'UBIFS filesystem', 'application/octet-stream', 'ubifs img bin');
def('uimage', 'disk', 'U-Boot legacy image (uImage)', 'application/octet-stream', 'uimage img bin ub itb');
def('android_boot', 'disk', 'Android boot image', 'application/octet-stream', 'img');
def('android_vendor_boot', 'disk', 'Android vendor boot image', 'application/octet-stream', 'img');
def('android_sparse', 'disk', 'Android sparse image', 'application/octet-stream', 'img simg');
def('vhd', 'disk', 'Virtual hard disk (VHD)', 'application/x-vhd', 'vhd avhd');
def('vhdx', 'disk', 'Virtual hard disk (VHDX)', 'application/x-vhdx', 'vhdx avhdx');
def('vmdk', 'disk', 'VMware virtual disk (VMDK)', 'application/x-vmdk', 'vmdk');
def('qcow', 'disk', 'QEMU copy-on-write disk (QCOW)', 'application/x-qemu-disk', 'qcow qcow2 qcow3 img');
def('vdi', 'disk', 'VirtualBox disk image (VDI)', 'application/x-virtualbox-vdi', 'vdi');
def('parallels_hdd', 'disk', 'Parallels disk image', 'application/octet-stream', 'hdd hds');
def('wim', 'disk', 'Windows Imaging Format (WIM)', 'application/x-ms-wim', 'wim esd swm');
def('dmg', 'disk', 'Apple disk image (DMG)', 'application/x-apple-diskimage', 'dmg smi img');
def('dmg_encrypted', 'disk', 'Encrypted Apple disk image', 'application/x-apple-diskimage', 'dmg sparseimage');
def('sparseimage', 'disk', 'Apple sparse disk image', 'application/x-apple-diskimage', 'sparseimage');
def('ntfs_mft', 'data', 'NTFS MFT records', 'application/octet-stream', ' mft bin');
def('intel_hex', 'text', 'Intel HEX firmware image', 'text/x-hex', 'hex ihex ihx h86 a43 mcs');
def('srec', 'text', 'Motorola S-record firmware image', 'text/x-srecord', 'srec s19 s28 s37 mot mhx s s1 s2 s3 hex');
// archives and compression
def('zip', 'archive', 'ZIP archive', 'application/zip', 'zip zipx', 'zip');
def('zip_sfx', 'archive', 'ZIP archive with prepended data', 'application/zip', 'zip exe sfx', 'zip');
def('ooxml_word', 'document', 'Word document (OOXML)', 'application/vnd.openxmlformats-officedocument.wordprocessingml.document', 'docx docm dotx dotm', 'zip');
def('ooxml_excel', 'document', 'Excel workbook (OOXML)', 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet', 'xlsx xlsm xltx xltm xlsb xlam', 'zip');
def('ooxml_ppt', 'document', 'PowerPoint presentation (OOXML)', 'application/vnd.openxmlformats-officedocument.presentationml.presentation', 'pptx pptm ppsx ppsm potx potm', 'zip');
def('ooxml_visio', 'document', 'Visio drawing (OOXML)', 'application/vnd.ms-visio.drawing', 'vsdx vsdm vstx vssx', 'zip');
def('ooxml', 'document', 'Office Open XML package', 'application/vnd.openxmlformats-package', 'docx xlsx pptx', 'zip');
def('xps', 'document', 'XPS document', 'application/vnd.ms-xpsdocument', 'xps oxps', 'zip');
def('odf', 'document', 'OpenDocument file', 'application/vnd.oasis.opendocument', 'odt ods odp odg odf odb odc odm ott ots otp otg', 'zip');
def('sxw', 'document', 'StarOffice / OpenOffice.org 1 document', 'application/vnd.sun.xml', 'sxw sxc sxi sxd', 'zip');
def('epub', 'document', 'EPUB e-book', 'application/epub+zip', 'epub', 'zip');
def('hwpx', 'document', 'Hangul document (HWPX)', 'application/hwp+zip', 'hwpx', 'zip');
def('iwork', 'document', 'Apple iWork document', 'application/zip', 'pages numbers key', 'zip');
def('jar', 'executable', 'Java archive (JAR)', 'application/java-archive', 'jar war ear rar sar', 'zip');
def('war', 'executable', 'Java web application archive (WAR)', 'application/java-archive', 'war jar', 'zip');
def('ear', 'executable', 'Java enterprise archive (EAR)', 'application/java-archive', 'ear jar', 'zip');
def('apk', 'executable', 'Android package (APK)', 'application/vnd.android.package-archive', 'apk apks xapk', 'zip');
def('aab', 'executable', 'Android app bundle (AAB)', 'application/octet-stream', 'aab', 'zip');
def('ipa', 'executable', 'iOS application archive (IPA)', 'application/octet-stream', 'ipa', 'zip');
def('appx', 'executable', 'Windows app package (APPX / MSIX)', 'application/vnd.ms-appx', 'appx msix', 'zip');
def('appxbundle', 'executable', 'Windows app bundle (APPXBUNDLE / MSIXBUNDLE)', 'application/vnd.ms-appx', 'appxbundle msixbundle', 'zip');
def('vsix', 'archive', 'Visual Studio extension (VSIX)', 'application/vsix', 'vsix', 'zip');
def('nupkg', 'archive', 'NuGet package', 'application/zip', 'nupkg snupkg', 'zip');
def('browser_ext', 'archive', 'Browser extension package', 'application/zip', 'xpi crx zip', 'zip');
def('crx', 'archive', 'Chrome extension (CRX)', 'application/x-chrome-extension', 'crx', 'zip');
def('wheel', 'archive', 'Python wheel', 'application/zip', 'whl', 'zip');
def('egg', 'archive', 'Python egg', 'application/zip', 'egg', 'zip');
def('pyzip', 'executable', 'Python zip application', 'application/zip', 'pyz pyzw zip', 'zip');
def('kmz', 'document', 'Google Earth KMZ', 'application/vnd.google-earth.kmz', 'kmz', 'zip');
def('3mf', 'document', '3D Manufacturing Format (3MF)', 'model/3mf', '3mf', 'zip');
def('npz', 'data', 'NumPy archive (NPZ)', 'application/zip', 'npz', 'zip');
def('pytorch', 'data', 'PyTorch model archive', 'application/zip', 'pt pth bin ckpt', 'zip');
def('sevenzip', 'archive', '7-Zip archive', 'application/x-7z-compressed', '7z', '7z');
def('rar', 'archive', 'RAR archive', 'application/vnd.rar', 'rar r00 cbr', 'rar');
def('rar_old', 'archive', 'RAR archive (version 1.4)', 'application/vnd.rar', 'rar', 'rar');
def('tar', 'archive', 'TAR archive', 'application/x-tar', 'tar', 'tar');
def('gzip', 'archive', 'gzip compressed data', 'application/gzip', 'gz tgz gzip svgz emz wmz', 'gzip');
def('bzip2', 'archive', 'bzip2 compressed data', 'application/x-bzip2', 'bz2 tbz2 tbz bz', 'bzip2');
def('xz', 'archive', 'XZ compressed data', 'application/x-xz', 'xz txz', 'xz');
def('lzma', 'archive', 'LZMA compressed data', 'application/x-lzma', 'lzma tlz', undefined);
def('lzip', 'archive', 'lzip compressed data', 'application/x-lzip', 'lz tlz', undefined);
def('lz4', 'archive', 'LZ4 frame', 'application/x-lz4', 'lz4 tlz4', undefined);
def('lz4_legacy', 'archive', 'LZ4 legacy frame', 'application/x-lz4', 'lz4', undefined);
def('zstd', 'archive', 'Zstandard compressed data', 'application/zstd', 'zst tzst zstd', 'zstd');
def('zlib', 'archive', 'zlib compressed data', 'application/zlib', 'zz zlib bin', undefined);
def('compress_z', 'archive', 'Unix compress (.Z) data', 'application/x-compress', 'z taz tz', undefined);
def('lha', 'archive', 'LHA / LZH archive', 'application/x-lzh-compressed', 'lzh lha', undefined);
def('arj', 'archive', 'ARJ archive', 'application/x-arj', 'arj', undefined);
def('ace', 'archive', 'ACE archive', 'application/x-ace-compressed', 'ace', undefined);
def('cab', 'archive', 'Microsoft Cabinet archive (CAB)', 'application/vnd.ms-cab-compressed', 'cab msu onepkg', 'cab');
def('iscab', 'archive', 'InstallShield cabinet', 'application/octet-stream', 'cab hdr', undefined);
def('cpio', 'archive', 'cpio archive', 'application/x-cpio', 'cpio cpgz', 'cpio');
def('rpm', 'archive', 'RPM package', 'application/x-rpm', 'rpm srpm', undefined);
def('xar', 'archive', 'XAR archive (macOS installer package)', 'application/x-xar', 'pkg xar xip mpkg', undefined);
def('stuffit', 'archive', 'StuffIt archive', 'application/x-stuffit', 'sit sitx', undefined);
def('alz', 'archive', 'ALZip archive', 'application/x-alz', 'alz', undefined);
def('egg_archive', 'archive', 'EGG archive (ALZip)', 'application/octet-stream', 'egg', undefined);
def('zpaq', 'archive', 'ZPAQ archive', 'application/octet-stream', 'zpaq', undefined);
def('snappy', 'archive', 'Snappy framed data', 'application/x-snappy-framed', 'sz snappy', undefined);
def('mozlz4', 'data', 'Mozilla LZ4 compressed file', 'application/octet-stream', 'jsonlz4 mozlz4 baklz4', undefined);
def('git_pack', 'data', 'Git pack file', 'application/x-git', 'pack', undefined);
def('git_index', 'data', 'Git index', 'application/x-git', '', undefined);
// documents
def('pdf', 'document', 'PDF document', 'application/pdf', 'pdf ai', undefined);
def('fdf', 'document', 'PDF form data (FDF)', 'application/vnd.fdf', 'fdf', undefined);
def('ole', 'document', 'OLE2 compound file', 'application/x-ole-storage', 'doc xls ppt msi msg', 'ole');
def('doc', 'document', 'Word 97-2003 document', 'application/msword', 'doc dot wiz', 'ole');
def('xls', 'document', 'Excel 97-2003 workbook', 'application/vnd.ms-excel', 'xls xlt xla xlw', 'ole');
def('ppt', 'document', 'PowerPoint 97-2003 presentation', 'application/vnd.ms-powerpoint', 'ppt pps pot', 'ole');
def('vsd', 'document', 'Visio 2003-2010 drawing', 'application/vnd.visio', 'vsd vss vst', 'ole');
def('pub', 'document', 'Publisher document', 'application/vnd.ms-publisher', 'pub', 'ole');
def('ole_encrypted', 'document', 'Encrypted Office document (password protected)', 'application/x-ole-storage', 'docx xlsx pptx docm xlsm pptm doc xls ppt', 'ole');
def('msi', 'executable', 'Windows Installer package (MSI)', 'application/x-msi', 'msi', 'ole');
def('msp', 'executable', 'Windows Installer patch (MSP)', 'application/x-ms-patch', 'msp', 'ole');
def('mst', 'data', 'Windows Installer transform (MST)', 'application/x-ms-transform', 'mst', 'ole');
def('hwp', 'document', 'Hangul document (HWP)', 'application/x-hwp', 'hwp', 'ole');
def('hwp3', 'document', 'Hangul document (HWP 3)', 'application/x-hwp', 'hwp', undefined);
def('thumbsdb', 'data', 'Windows thumbnail cache (Thumbs.db)', 'application/x-ole-storage', 'db', 'ole');
def('jumplist_auto', 'shortcut', 'Windows jump list (automatic destinations)', 'application/x-ole-storage', 'automaticdestinations-ms', 'ole');
def('jumplist_custom', 'shortcut', 'Windows jump list (custom destinations)', 'application/octet-stream', 'customdestinations-ms', undefined);
def('rtf', 'document', 'Rich Text Format document', 'application/rtf', 'rtf doc wri', undefined);
def('onenote', 'document', 'OneNote section', 'application/onenote', 'one', undefined);
def('onenote_toc', 'document', 'OneNote table of contents', 'application/onenote', 'onetoc2', undefined);
def('chm', 'document', 'Compiled HTML Help (CHM)', 'application/vnd.ms-htmlhelp', 'chm chi chw', undefined);
def('postscript', 'document', 'PostScript document', 'application/postscript', 'ps eps epsf epsi ai', undefined);
def('eps_binary', 'document', 'DOS EPS binary file', 'application/postscript', 'eps epsf', undefined);
def('djvu', 'document', 'DjVu document', 'image/vnd.djvu', 'djvu djv', undefined);
def('mobi', 'document', 'Mobipocket e-book', 'application/x-mobipocket-ebook', 'mobi azw azw3 prc', undefined);
def('palmdoc', 'document', 'PalmDOC e-book', 'application/vnd.palm', 'pdb prc', undefined);
def('wordperfect', 'document', 'WordPerfect document', 'application/vnd.wordperfect', 'wpd wp wp5 wp6 wpt', undefined);
// email
def('eml', 'email', 'Email message (RFC 5322)', 'message/rfc822', 'eml msg txt mht', undefined);
def('mbox', 'email', 'Mailbox (mbox)', 'application/mbox', 'mbox mbx mbs', undefined);
def('msg', 'email', 'Outlook message (MSG)', 'application/vnd.ms-outlook', 'msg oft', 'ole');
def('tnef', 'email', 'TNEF attachment (winmail.dat)', 'application/vnd.ms-tnef', 'dat tnef', undefined);
def('pst', 'email', 'Outlook data file (PST / OST)', 'application/vnd.ms-outlook-pst', 'pst ost', undefined);
def('mhtml', 'document', 'MHTML web archive', 'multipart/related', 'mht mhtml eml', undefined);
// images
def('png', 'image', 'PNG image', 'image/png', 'png', undefined);
def('apng', 'image', 'Animated PNG image', 'image/apng', 'png apng', undefined);
def('jpeg', 'image', 'JPEG image', 'image/jpeg', 'jpg jpeg jpe jfif jif pjpeg pjp', undefined);
def('jp2', 'image', 'JPEG 2000 image', 'image/jp2', 'jp2 jpx jpf jpm mj2 j2k', undefined);
def('j2k', 'image', 'JPEG 2000 codestream', 'image/x-jp2-codestream', 'j2k j2c jpc jp2', undefined);
def('jxl', 'image', 'JPEG XL image', 'image/jxl', 'jxl', undefined);
def('jxr', 'image', 'JPEG XR image', 'image/jxr', 'jxr wdp hdp', undefined);
def('gif', 'image', 'GIF image', 'image/gif', 'gif', undefined);
def('bmp', 'image', 'BMP image', 'image/bmp', 'bmp dib rle', undefined);
def('dib', 'image', 'Device-independent bitmap (headerless BMP)', 'image/bmp', 'dib bmp', undefined);
def('tiff', 'image', 'TIFF image', 'image/tiff', 'tif tiff', undefined);
def('bigtiff', 'image', 'BigTIFF image', 'image/tiff', 'tif tiff btf tf8', undefined);
def('dng', 'image', 'Adobe DNG raw image', 'image/x-adobe-dng', 'dng', undefined);
def('cr2', 'image', 'Canon CR2 raw image', 'image/x-canon-cr2', 'cr2', undefined);
def('cr3', 'image', 'Canon CR3 raw image', 'image/x-canon-cr3', 'cr3', undefined);
def('crw', 'image', 'Canon CRW raw image', 'image/x-canon-crw', 'crw', undefined);
def('nef', 'image', 'Nikon NEF raw image', 'image/x-nikon-nef', 'nef nrw', undefined);
def('arw', 'image', 'Sony ARW raw image', 'image/x-sony-arw', 'arw srf sr2', undefined);
def('orf', 'image', 'Olympus ORF raw image', 'image/x-olympus-orf', 'orf', undefined);
def('rw2', 'image', 'Panasonic RW2 raw image', 'image/x-panasonic-rw2', 'rw2 raw rwl', undefined);
def('pef', 'image', 'Pentax PEF raw image', 'image/x-pentax-pef', 'pef', undefined);
def('raf', 'image', 'Fujifilm RAF raw image', 'image/x-fuji-raf', 'raf', undefined);
def('webp', 'image', 'WebP image', 'image/webp', 'webp', undefined);
def('heif', 'image', 'HEIF / HEIC image', 'image/heic', 'heic heif heics heifs hif', undefined);
def('avif', 'image', 'AVIF image', 'image/avif', 'avif avifs', undefined);
def('ico', 'image', 'Windows icon (ICO)', 'image/vnd.microsoft.icon', 'ico', undefined);
def('cur', 'image', 'Windows cursor (CUR)', 'image/x-win-bitmap', 'cur', undefined);
def('ani', 'image', 'Windows animated cursor (ANI)', 'application/x-navi-animation', 'ani', undefined);
def('icns', 'image', 'Apple icon image (ICNS)', 'image/x-icns', 'icns', undefined);
def('psd', 'image', 'Photoshop document', 'image/vnd.adobe.photoshop', 'psd psb pdd', undefined);
def('xcf', 'image', 'GIMP image (XCF)', 'image/x-xcf', 'xcf', undefined);
def('dds', 'image', 'DirectDraw surface (DDS)', 'image/vnd-ms.dds', 'dds', undefined);
def('tga', 'image', 'Targa image (TGA)', 'image/x-tga', 'tga icb vda vst tpic', undefined);
def('pcx', 'image', 'PCX image', 'image/vnd.zbrush.pcx', 'pcx pcc dcx', undefined);
def('emf', 'image', 'Enhanced metafile (EMF)', 'image/emf', 'emf emz', undefined);
def('wmf', 'image', 'Windows metafile (WMF)', 'image/wmf', 'wmf wmz apm', undefined);
def('svg', 'image', 'SVG image', 'image/svg+xml', 'svg svgz', undefined);
def('exr', 'image', 'OpenEXR image', 'image/x-exr', 'exr', undefined);
def('pnm', 'image', 'Netpbm image (PBM / PGM / PPM / PAM)', 'image/x-portable-anymap', 'pnm pbm pgm ppm pam pfm', undefined);
def('qoi', 'image', 'QOI image', 'image/qoi', 'qoi', undefined);
def('fits', 'image', 'FITS image', 'image/fits', 'fits fit fts', undefined);
def('hdr', 'image', 'Radiance HDR image', 'image/vnd.radiance', 'hdr pic rgbe', undefined);
// audio and video
def('wav', 'audio', 'WAV audio', 'audio/wav', 'wav wave bwf', undefined);
def('avi', 'video', 'AVI video', 'video/x-msvideo', 'avi divx', undefined);
def('riff', 'data', 'RIFF container', 'application/octet-stream', 'riff', undefined);
def('rmid', 'audio', 'RIFF MIDI', 'audio/mid', 'rmi mid', undefined);
def('sf2', 'audio', 'SoundFont 2 bank', 'audio/x-soundfont', 'sf2 sbk', undefined);
def('dls', 'audio', 'DLS instrument collection', 'audio/dls', 'dls', undefined);
def('cdxa', 'video', 'Video CD (RIFF CDXA)', 'video/mpeg', 'dat mpg', undefined);
def('mp3', 'audio', 'MP3 audio', 'audio/mpeg', 'mp3 mp2 mpga', undefined);
def('id3', 'audio', 'Audio with ID3 tag', 'audio/mpeg', 'mp3 aac flac', undefined);
def('aac', 'audio', 'AAC audio (ADTS)', 'audio/aac', 'aac adts', undefined);
def('flac', 'audio', 'FLAC audio', 'audio/flac', 'flac fla', undefined);
def('ogg', 'audio', 'Ogg container', 'application/ogg', 'ogg ogx', undefined);
def('vorbis', 'audio', 'Ogg Vorbis audio', 'audio/ogg', 'ogg oga', undefined);
def('opus', 'audio', 'Ogg Opus audio', 'audio/opus', 'opus ogg oga', undefined);
def('speex', 'audio', 'Ogg Speex audio', 'audio/ogg', 'spx ogg', undefined);
def('ogg_flac', 'audio', 'Ogg FLAC audio', 'audio/ogg', 'oga ogg', undefined);
def('theora', 'video', 'Ogg Theora video', 'video/ogg', 'ogv ogg', undefined);
def('midi', 'audio', 'MIDI sequence', 'audio/midi', 'mid midi smf kar', undefined);
def('aiff', 'audio', 'AIFF audio', 'audio/aiff', 'aiff aif aifc afc', undefined);
def('iff', 'image', 'IFF container (ILBM / 8SVX / ANIM)', 'application/x-iff', 'iff ilbm lbm 8svx anim', undefined);
def('au', 'audio', 'Sun / NeXT audio (AU)', 'audio/basic', 'au snd', undefined);
def('amr', 'audio', 'AMR audio', 'audio/amr', 'amr awb 3ga', undefined);
def('caf', 'audio', 'Core Audio Format (CAF)', 'audio/x-caf', 'caf', undefined);
def('wavpack', 'audio', 'WavPack audio', 'audio/x-wavpack', 'wv wvc', undefined);
def('ape', 'audio', 'Monkey\'s Audio (APE)', 'audio/x-ape', 'ape', undefined);
def('musepack', 'audio', 'Musepack audio', 'audio/x-musepack', 'mpc mpp mp+', undefined);
def('dsf', 'audio', 'DSD stream file (DSF)', 'audio/x-dsf', 'dsf', undefined);
def('asf', 'video', 'ASF container (WMA / WMV)', 'video/x-ms-asf', 'asf wma wmv dvr-ms', undefined);
def('wma', 'audio', 'Windows Media Audio (ASF)', 'audio/x-ms-wma', 'wma asf', undefined);
def('wmv', 'video', 'Windows Media Video (ASF)', 'video/x-ms-wmv', 'wmv asf', undefined);
def('mp4', 'video', 'MPEG-4 video', 'video/mp4', 'mp4 m4v m4p mp4v f4v', undefined);
def('m4a', 'audio', 'MPEG-4 audio', 'audio/mp4', 'm4a m4b m4p m4r mp4', undefined);
def('mov', 'video', 'QuickTime movie', 'video/quicktime', 'mov qt moov', undefined);
def('3gp', 'video', '3GPP multimedia', 'video/3gpp', '3gp 3g2 3gpp 3gp2', undefined);
def('isobmff', 'video', 'ISO base media file', 'video/mp4', 'mp4 m4a mov', undefined);
def('mkv', 'video', 'Matroska video', 'video/x-matroska', 'mkv mka mks mk3d', undefined);
def('webm', 'video', 'WebM video', 'video/webm', 'webm weba', undefined);
def('flv', 'video', 'Flash video (FLV)', 'video/x-flv', 'flv f4v', undefined);
def('mpeg_ps', 'video', 'MPEG program stream', 'video/mpeg', 'mpg mpeg vob mod m2p ps', undefined);
def('mpeg_video', 'video', 'MPEG video elementary stream', 'video/mpeg', 'mpg mpeg m1v m2v mpv', undefined);
def('mpeg_ts', 'video', 'MPEG transport stream', 'video/mp2t', 'ts mts m2ts m2t tsv tsa', undefined);
def('swf', 'video', 'Adobe Flash (SWF)', 'application/x-shockwave-flash', 'swf', undefined);
def('realmedia', 'video', 'RealMedia', 'application/vnd.rn-realmedia', 'rm rmvb ra', undefined);
// databases and stores
def('sqlite', 'database', 'SQLite 3 database', 'application/vnd.sqlite3', 'sqlite sqlite3 db db3 sqlitedb s3db sl3 storedata', undefined);
def('sqlite_wal', 'database', 'SQLite write-ahead log', 'application/octet-stream', 'db-wal sqlite-wal wal', undefined);
def('sqlite_journal', 'database', 'SQLite rollback journal', 'application/octet-stream', 'db-journal sqlite-journal journal', undefined);
def('ese', 'database', 'ESE database (EDB)', 'application/octet-stream', 'edb dat db sdb', undefined);
def('regf', 'database', 'Windows registry hive', 'application/octet-stream', 'dat hve hiv sav', undefined);
def('regf_log', 'database', 'Windows registry transaction log', 'application/octet-stream', 'log log1 log2', undefined);
def('creg', 'database', 'Windows 9x registry file', 'application/octet-stream', 'dat da0', undefined);
def('reg_pol', 'database', 'Group Policy registry file (registry.pol)', 'application/octet-stream', 'pol', undefined);
def('leveldb_table', 'database', 'LevelDB table file', 'application/octet-stream', 'ldb sst', undefined);
def('rocksdb_table', 'database', 'RocksDB table file', 'application/octet-stream', 'sst', undefined);
def('bdb', 'database', 'Berkeley DB database', 'application/x-berkeley-db', 'db bdb', undefined);
def('access', 'database', 'Microsoft Access database', 'application/x-msaccess', 'mdb accdb mde accde mdw', undefined);
def('dbase', 'database', 'dBase / xBase table (DBF)', 'application/x-dbf', 'dbf', undefined);
def('realm', 'database', 'Realm database', 'application/octet-stream', 'realm', undefined);
def('keepass', 'database', 'KeePass password database', 'application/x-keepass2', 'kdbx kdb', undefined);
def('keychain', 'database', 'Apple keychain', 'application/octet-stream', 'keychain keychain-db', undefined);
def('gpg_keybox', 'database', 'GnuPG keybox', 'application/octet-stream', 'kbx', undefined);
def('ds_store', 'data', 'macOS folder metadata (.DS_Store)', 'application/octet-stream', 'ds_store', undefined);
def('appledouble', 'data', 'AppleDouble / AppleSingle resource data', 'application/applefile', '', undefined);
def('mmdb', 'database', 'MaxMind DB (GeoIP database)', 'application/octet-stream', 'mmdb', undefined);
def('journald', 'data', 'systemd journal file', 'application/octet-stream', 'journal journal~', undefined);
// system and forensic artefacts
def('evtx', 'data', 'Windows event log (EVTX)', 'application/octet-stream', 'evtx', undefined);
def('evt', 'data', 'Windows event log (EVT, legacy)', 'application/octet-stream', 'evt', undefined);
def('prefetch', 'data', 'Windows prefetch file', 'application/octet-stream', 'pf', undefined);
def('prefetch_mam', 'data', 'Windows prefetch file (compressed)', 'application/octet-stream', 'pf', undefined);
def('lnk', 'shortcut', 'Windows shortcut (LNK)', 'application/x-ms-shortcut', 'lnk', undefined);
def('url', 'shortcut', 'Internet shortcut (URL file)', 'application/x-mswinurl', 'url website', undefined);
def('minidump', 'data', 'Windows minidump', 'application/x-dmp', 'dmp mdmp hdmp', undefined);
def('kernel_dump', 'data', 'Windows kernel memory dump', 'application/x-dmp', 'dmp', undefined);
def('hiberfil', 'data', 'Windows hibernation file', 'application/octet-stream', 'sys', undefined);
def('pcap', 'data', 'Packet capture (pcap)', 'application/vnd.tcpdump.pcap', 'pcap cap dmp', undefined);
def('pcapng', 'data', 'Packet capture (pcapng)', 'application/x-pcapng', 'pcapng ntar', undefined);
def('netmon', 'data', 'Network Monitor capture', 'application/octet-stream', 'cap', undefined);
def('snoop', 'data', 'Snoop packet capture', 'application/octet-stream', 'snoop cap', undefined);
def('thumbcache', 'data', 'Windows thumbnail cache (thumbcache)', 'application/octet-stream', 'db', undefined);
def('wmi_mapping', 'data', 'WMI repository mapping file', 'application/octet-stream', 'map', undefined);
def('task_xml', 'data', 'Windows scheduled task definition', 'text/xml', 'xml job', undefined);
def('dpapi', 'data', 'DPAPI encrypted blob', 'application/octet-stream', 'bin dat', undefined);
// crypto and certificates
def('pem', 'certificate', 'PEM block', 'application/x-pem-file', 'pem crt cer key csr pub p7b p7c', undefined);
def('x509_der', 'certificate', 'X.509 certificate (DER)', 'application/pkix-cert', 'cer crt der', undefined);
def('crl_der', 'certificate', 'X.509 certificate revocation list (DER)', 'application/pkix-crl', 'crl der', undefined);
def('csr_der', 'certificate', 'PKCS#10 certificate request (DER)', 'application/pkcs10', 'csr p10 der req', undefined);
def('pkcs7_der', 'certificate', 'PKCS#7 / CMS structure (DER)', 'application/pkcs7-mime', 'p7b p7c p7s p7m spc cat sig der', undefined);
def('pkcs8_der', 'certificate', 'PKCS#8 private key (DER)', 'application/pkcs8', 'key der p8 pk8', undefined);
def('pkcs8_enc_der', 'certificate', 'Encrypted PKCS#8 private key (DER)', 'application/pkcs8-encrypted', 'key der p8 pk8', undefined);
def('pkcs1_der', 'certificate', 'RSA private key (PKCS#1, DER)', 'application/octet-stream', 'key der', undefined);
def('ec_key_der', 'certificate', 'EC private key (DER)', 'application/octet-stream', 'key der', undefined);
def('spki_der', 'certificate', 'Public key (SubjectPublicKeyInfo, DER)', 'application/octet-stream', 'pub der key', undefined);
def('pkcs12', 'certificate', 'PKCS#12 key store', 'application/x-pkcs12', 'p12 pfx', undefined);
def('asn1_der', 'certificate', 'ASN.1 DER structure', 'application/octet-stream', 'der cer crt bin', undefined);
def('openssh_key', 'certificate', 'OpenSSH private key', 'application/octet-stream', ' key pem', undefined);
def('ssh_pub', 'certificate', 'SSH public key', 'text/plain', 'pub', undefined);
def('ssh2_pub', 'certificate', 'SSH2 public key (RFC 4716)', 'text/plain', 'pub', undefined);
def('ppk', 'certificate', 'PuTTY private key (PPK)', 'text/plain', 'ppk', undefined);
def('pgp_binary', 'certificate', 'OpenPGP binary data', 'application/pgp-encrypted', 'gpg pgp sig asc key bin', undefined);
def('pgp_armor', 'certificate', 'OpenPGP armored data', 'application/pgp-keys', 'asc gpg pgp sig key txt', undefined);
def('jks', 'certificate', 'Java key store (JKS)', 'application/x-java-keystore', 'jks keystore ks', undefined);
def('jceks', 'certificate', 'Java key store (JCEKS)', 'application/x-java-jce-keystore', 'jceks jks', undefined);
def('bks', 'certificate', 'Bouncy Castle key store (BKS)', 'application/octet-stream', 'bks keystore', undefined);
def('age', 'certificate', 'age encrypted file', 'application/octet-stream', 'age', undefined);
def('luks', 'disk', 'LUKS encrypted volume', 'application/octet-stream', 'img luks', undefined);
// fonts
def('ttf', 'font', 'TrueType font', 'font/ttf', 'ttf tte dfont', undefined);
def('otf', 'font', 'OpenType font (CFF)', 'font/otf', 'otf', undefined);
def('ttc', 'font', 'TrueType / OpenType font collection', 'font/collection', 'ttc otc', undefined);
def('woff', 'font', 'Web Open Font Format (WOFF)', 'font/woff', 'woff', undefined);
def('woff2', 'font', 'Web Open Font Format 2 (WOFF2)', 'font/woff2', 'woff2', undefined);
def('eot', 'font', 'Embedded OpenType font (EOT)', 'application/vnd.ms-fontobject', 'eot', undefined);
def('type1', 'font', 'PostScript Type 1 font', 'application/x-font-type1', 'pfa pfb t1', undefined);
// serialization and data
def('java_ser', 'data', 'Java serialized object', 'application/x-java-serialized-object', 'ser bin dat', undefined);
def('pickle', 'data', 'Python pickle', 'application/x-python-pickle', 'pkl pickle p bin dat', undefined);
def('binaryformatter', 'data', '.NET BinaryFormatter stream', 'application/octet-stream', 'bin dat', undefined);
def('avro', 'data', 'Avro object container', 'application/avro', 'avro', undefined);
def('parquet', 'data', 'Parquet file', 'application/vnd.apache.parquet', 'parquet', undefined);
def('orc', 'data', 'ORC file', 'application/octet-stream', 'orc', undefined);
def('arrow', 'data', 'Arrow IPC file', 'application/vnd.apache.arrow.file', 'arrow feather', undefined);
def('feather1', 'data', 'Feather file (version 1)', 'application/octet-stream', 'feather', undefined);
def('hdf5', 'data', 'HDF5 data file', 'application/x-hdf5', 'h5 hdf5 he5 hdf nc keras', undefined);
def('hdf4', 'data', 'HDF4 data file', 'application/x-hdf', 'hdf hdf4 h4', undefined);
def('netcdf', 'data', 'NetCDF classic file', 'application/x-netcdf', 'nc cdf', undefined);
def('npy', 'data', 'NumPy array (NPY)', 'application/octet-stream', 'npy', undefined);
def('mat', 'data', 'MATLAB data file (MAT)', 'application/x-matlab-data', 'mat', undefined);
def('bplist', 'data', 'Apple binary property list', 'application/x-bplist', 'plist bplist strings nib webloc', undefined);
def('torrent', 'data', 'BitTorrent metainfo', 'application/x-bittorrent', 'torrent', undefined);
def('bencode', 'data', 'Bencoded data', 'application/octet-stream', 'benc', undefined);
def('safetensors', 'data', 'Safetensors model weights', 'application/octet-stream', 'safetensors', undefined);
def('gguf', 'data', 'GGUF model file', 'application/octet-stream', 'gguf', undefined);
def('tzif', 'data', 'Time zone information (TZif)', 'application/octet-stream', '', undefined);
def('terminfo', 'data', 'Compiled terminfo entry', 'application/octet-stream', '', undefined);
def('mo', 'data', 'GNU message catalog (MO)', 'application/x-gettext-translation', 'mo gmo', undefined);
def('icc', 'data', 'ICC colour profile', 'application/vnd.iccprofile', 'icc icm', undefined);
def('llvm_bc', 'executable', 'LLVM bitcode', 'application/x-llvm', 'bc');
def('lzfse', 'archive', 'LZFSE compressed data', 'application/x-lzfse', 'lzfse');
def('typedstream', 'data', 'NeXT / Apple typedstream', 'application/octet-stream', '');
def('gvariant', 'database', 'GVariant database', 'application/octet-stream', 'gresource');
def('ktx', 'image', 'Khronos KTX texture', 'image/ktx', 'ktx ktx2');
def('sunraster', 'image', 'Sun raster image', 'image/x-sun-raster', 'ras sun im1 im8 im24 im32');
def('sgi', 'image', 'SGI image', 'image/x-sgi', 'sgi rgb rgba bw int inta');
def('portable_pdb', 'data', 'Portable PDB / .NET metadata', 'application/octet-stream', 'pdb');
def('qm', 'data', 'Qt translation (QM)', 'application/octet-stream', 'qm');
def('qrc', 'data', 'Qt binary resource (RCC)', 'application/octet-stream', 'rcc');
def('scpt', 'script', 'Compiled AppleScript', 'application/octet-stream', 'scpt scptd');
def('gir', 'data', 'GObject introspection typelib', 'application/octet-stream', 'typelib');
def('glb', 'data', 'glTF binary model', 'model/gltf-binary', 'glb');
def('voc', 'audio', 'Creative voice file', 'audio/x-voc', 'voc');
def('openssl_enc', 'certificate', 'OpenSSL encrypted data (salted)', 'application/octet-stream', 'enc bin dat aes');
def('vim_swap', 'data', 'Vim swap file', 'application/octet-stream', 'swp swo swn');
def('shapefile', 'data', 'ESRI shapefile', 'application/x-esri-shape', 'shp shx');
def('stata', 'data', 'Stata data file', 'application/x-stata-dta', 'dta');
def('gpg_trustdb', 'database', 'GnuPG trust database', 'application/octet-stream', 'gpg');
def('magic_mgc', 'data', 'Compiled magic database', 'application/octet-stream', 'mgc');
def('winres', 'data', 'Windows compiled resources (RES)', 'application/octet-stream', 'res');
def('metallib', 'executable', 'Metal shader library', 'application/octet-stream', 'metallib');
def('nut', 'video', 'NUT multimedia container', 'video/x-nut', 'nut');
def('gimp_brush', 'image', 'GIMP brush / pattern', 'image/x-gimp-gbr', 'gbr gpat pat');
def('usdc', 'data', 'USD crate (binary scene description)', 'model/vnd.usd', 'usdc usd');
def('dvi', 'document', 'TeX DVI document', 'application/x-dvi', 'dvi');
def('efi_fat', 'executable', 'Apple universal EFI binary', 'application/octet-stream', 'efi');
def('pci_rom', 'disk', 'PCI expansion ROM', 'application/octet-stream', 'rom bin efirom');
def('img4', 'data', 'Apple Image4 container', 'application/octet-stream', 'im4p img4 im4m');
def('mvg', 'image', 'ImageMagick vector graphic (MVG)', 'image/x-mvg', 'mvg');
def('mork', 'database', 'Mozilla Mork database', 'text/plain', 'msf mab mork');
def('usda', 'data', 'USD ASCII scene description', 'model/vnd.usda', 'usda usd');
def('sfd', 'font', 'Spline font database (SFD)', 'application/x-font-sfd', 'sfd');
def('afm', 'text', 'Adobe font metrics (AFM)', 'application/x-font-afm', 'afm');
def('ppd', 'text', 'PostScript printer description (PPD)', 'application/vnd.cups-ppd', 'ppd');
def('texinfo', 'text', 'GNU Info document', 'text/plain', 'info');
// scripts and text
def('shell', 'script', 'Shell script', 'text/x-shellscript', 'sh bash zsh ksh csh command tool fish', undefined);
def('powershell', 'script', 'PowerShell script', 'application/x-powershell', 'ps1 psm1 psd1 ps1xml pssc', undefined);
def('batch', 'script', 'Windows batch script', 'application/x-bat', 'bat cmd btm', undefined);
def('vbscript', 'script', 'VBScript / VBA source', 'text/vbscript', 'vbs vba bas cls frm vb', undefined);
def('vbe_jse', 'script', 'Encoded Windows script (VBE / JSE)', 'text/plain', 'vbe jse', undefined);
def('jscript', 'script', 'JScript (Windows Script Host)', 'text/jscript', 'js jse wsf', undefined);
def('javascript', 'script', 'JavaScript source', 'text/javascript', 'js mjs cjs jsx es6 gs', undefined);
def('typescript', 'script', 'TypeScript source', 'application/typescript', 'ts tsx mts cts', undefined);
def('python', 'script', 'Python source', 'text/x-python', 'py pyw pyi pyx', undefined);
def('perl', 'script', 'Perl script', 'text/x-perl', 'pl pm t cgi', undefined);
def('ruby', 'script', 'Ruby script', 'text/x-ruby', 'rb rake gemspec ru', undefined);
def('php', 'script', 'PHP script', 'application/x-php', 'php phtml php3 php4 php5 php7 phps inc', undefined);
def('lua', 'script', 'Lua script', 'text/x-lua', 'lua', undefined);
def('applescript', 'script', 'AppleScript source', 'text/x-applescript', 'applescript scpt', undefined);
def('tcl', 'script', 'Tcl script', 'text/x-tcl', 'tcl tk', undefined);
def('awk', 'script', 'AWK script', 'text/x-awk', 'awk', undefined);
def('server_page', 'script', 'Server-side page (ASP / ASPX / JSP)', 'text/plain', 'asp aspx asa ascx ashx jsp jspx cshtml');
def('hta', 'script', 'HTML Application (HTA)', 'application/hta', 'hta', undefined);
def('wsf', 'script', 'Windows Script File / scriptlet (WSF / SCT / WSC)', 'text/xml', 'wsf sct wsc', undefined);
def('msbuild', 'script', 'MSBuild project (can run inline tasks)', 'text/xml', 'csproj vbproj vcxproj proj targets props xml', undefined);
def('xsl', 'script', 'XSL stylesheet (can embed script)', 'application/xslt+xml', 'xsl xslt', undefined);
def('sylk', 'document', 'Symbolic link spreadsheet (SYLK)', 'application/x-sylk', 'slk sylk', undefined);
def('iqy', 'script', 'Excel web query (IQY)', 'text/x-ms-iqy', 'iqy', undefined);
def('scf', 'shortcut', 'Windows Explorer command file (SCF)', 'text/plain', 'scf', undefined);
def('settingcontent', 'shortcut', 'Windows settings shortcut (SettingContent-ms)', 'text/xml', 'settingcontent-ms', undefined);
def('library_ms', 'shortcut', 'Windows library / search connector', 'text/xml', 'library-ms searchconnector-ms search-ms', undefined);
def('desktop_entry', 'shortcut', 'Desktop entry (.desktop launcher)', 'application/x-desktop', 'desktop', undefined);
def('webloc', 'shortcut', 'macOS web location (XML plist)', 'application/x-plist', 'webloc', undefined);
def('reg', 'script', 'Registry script', 'text/x-ms-regedit', 'reg', undefined);
def('inf', 'script', 'INF / autorun configuration', 'text/plain', 'inf ini', undefined);
def('html', 'document', 'HTML document', 'text/html', 'html htm xhtml shtml hta mht', undefined);
def('xml', 'data', 'XML document', 'text/xml', 'xml xsd dtd rdf config manifest resx xaml plist kml gpx rss atom', undefined);
def('plist_xml', 'data', 'XML property list', 'application/x-plist', 'plist xml strings', undefined);
def('office_xml2003', 'document', 'Office 2003 XML document', 'text/xml', 'xml doc xls', undefined);
def('json', 'data', 'JSON document', 'application/json', 'json jsonl ndjson geojson map har ipynb webmanifest', undefined);
def('yaml', 'data', 'YAML document', 'application/yaml', 'yaml yml', undefined);
def('toml', 'data', 'TOML document', 'application/toml', 'toml', undefined);
def('ini', 'data', 'INI-style configuration', 'text/plain', 'ini cfg conf inf url desktop properties', undefined);
def('csv', 'data', 'CSV text', 'text/csv', 'csv tsv tab txt', undefined);
def('sql', 'script', 'SQL script / dump', 'application/sql', 'sql ddl dml', undefined);
def('dockerfile', 'script', 'Dockerfile', 'text/x-dockerfile', 'dockerfile', undefined);
def('makefile', 'script', 'Makefile', 'text/x-makefile', 'mk mak make', undefined);
def('yara', 'data', 'YARA rule file', 'text/plain', 'yar yara rule rules', undefined);
def('sigma', 'data', 'Sigma detection rule', 'application/yaml', 'yml yaml', undefined);
def('c', 'text', 'C source', 'text/x-c', 'c h', undefined);
def('cpp', 'text', 'C++ source', 'text/x-c++', 'cpp cc cxx c++ hpp hh hxx h ipp inl', undefined);
def('objc', 'text', 'Objective-C source', 'text/x-objective-c', 'm mm h', undefined);
def('csharp', 'text', 'C# source', 'text/x-csharp', 'cs csx', undefined);
def('java', 'text', 'Java source', 'text/x-java', 'java', undefined);
def('kotlin', 'text', 'Kotlin source', 'text/x-kotlin', 'kt kts', undefined);
def('go', 'text', 'Go source', 'text/x-go', 'go', undefined);
def('rust', 'text', 'Rust source', 'text/x-rust', 'rs', undefined);
def('swift', 'text', 'Swift source', 'text/x-swift', 'swift', undefined);
def('css', 'text', 'CSS stylesheet', 'text/css', 'css scss less', undefined);
def('markdown', 'text', 'Markdown text', 'text/markdown', 'md markdown mdown mkd rst', undefined);
def('latex', 'text', 'TeX / LaTeX source', 'application/x-tex', 'tex sty cls ltx bib', undefined);
def('diff', 'text', 'Unified diff / patch', 'text/x-diff', 'diff patch', undefined);
def('ical', 'data', 'iCalendar data', 'text/calendar', 'ics ical ifb vcs', undefined);
def('vcard', 'data', 'vCard contact', 'text/vcard', 'vcf vcard', undefined);
def('m3u', 'data', 'M3U playlist', 'audio/x-mpegurl', 'm3u m3u8', undefined);
def('srt', 'text', 'SubRip subtitles', 'application/x-subrip', 'srt', undefined);
def('webvtt', 'text', 'WebVTT subtitles', 'text/vtt', 'vtt', undefined);
def('base64', 'text', 'Base64 text', 'text/plain', 'txt b64 base64', undefined);
def('hexdump', 'text', 'Hex-encoded data', 'text/plain', 'txt hex', undefined);
def('text', 'text', 'Plain text', 'text/plain', 'txt log text md', undefined);
// fallback
def('empty', 'unknown', 'Empty file', 'application/x-empty', '', undefined);
def('unknown', 'unknown', 'Unrecognised binary data', 'application/octet-stream', '', undefined);

export const FILE_TYPES = Object.values(TYPES)
  .filter((t) => t.id !== 'empty' && t.id !== 'unknown')
  .map((t) => ({ family: t.family, type: t.type, extensions: t.extensions.filter(Boolean), mime: t.mime }));

// Build a result object for a type id.
function hit(id, extra = {}) {
  const t = TYPES[id] || TYPES.unknown;
  const r = { id: t.id, family: t.family, type: t.type, mime: t.mime, extensions: t.extensions.slice(), detail: '', how: '', ...extra };
  if (r.container === undefined && CONTAINER_OF[t.id]) r.container = CONTAINER_OF[t.id];
  return r;
}

// ---------------------------------------------------------------------------
// ZIP: end of central directory (incl. ZIP64), full entry list
// ---------------------------------------------------------------------------
let UTF8_FATAL = null;
function decodeName(bytes, utf8Flag) {
  let ascii7 = true;
  for (let i = 0; i < bytes.length; i++) if (bytes[i] >= 0x80) { ascii7 = false; break; }
  if (ascii7) return String.fromCharCode.apply(null, bytes);
  try { UTF8_FATAL = UTF8_FATAL || new TextDecoder('utf-8', { fatal: true }); return UTF8_FATAL.decode(bytes); } catch { /* not UTF-8 */ }
  let s = '';
  for (let i = 0; i < bytes.length; i++) s += String.fromCharCode(bytes[i]);
  return utf8Flag ? s : s;
}

// Locate a consistent EOCD near the end. Returns null or
// { eocd, end, cdStart, cdSize, total, zip64, delta, comment }.
function findZipEocd(b) {
  if (b.length < 22) return null;
  const min = Math.max(0, b.length - 65557);
  for (let i = b.length - 22; i >= min; i--) {
    i = b.lastIndexOf(0x50, i);
    if (i < min) break;
    if (b[i + 1] !== 0x4b || b[i + 2] !== 5 || b[i + 3] !== 6) continue;
    const commentLen = u16(b, i + 20);
    if (i + 22 + commentLen > b.length) continue;
    let total = u16(b, i + 10);
    let cdSize = u32(b, i + 12);
    let cdOff = u32(b, i + 16);
    let zip64 = false;
    if (i >= 20 && b[i - 20] === 0x50 && b[i - 19] === 0x4b && b[i - 18] === 6 && b[i - 17] === 7) {
      const recDeclared = u64(b, i - 20 + 8);
      let rec = -1;
      if (hasZ64(b, recDeclared)) rec = recDeclared;
      else if (i - 76 >= 0 && hasZ64(b, i - 76)) rec = i - 76;
      if (rec >= 0) {
        zip64 = true;
        total = u64(b, rec + 32);
        cdSize = u64(b, rec + 40);
        cdOff = u64(b, rec + 48);
        const cdStart = rec - cdSize;
        if (cdStart >= 0 && (total === 0 || hasAscii(b, 'PK\u0001\u0002', cdStart))) {
          return { eocd: i, end: i + 22 + commentLen, cdStart, cdSize, total, zip64, delta: cdStart - cdOff, comment: ascii(b, i + 22, commentLen) };
        }
        continue;
      }
    }
    let cdStart = i - cdSize;
    // some writers put the central directory first (offsets still absolute)
    if ((cdStart < 0 || !hasAscii(b, 'PK\u0001\u0002', cdStart)) && total > 0 && cdOff + 46 <= b.length && hasAscii(b, 'PK\u0001\u0002', cdOff)) cdStart = cdOff;
    if (cdStart < 0) continue;
    if (total > 0 && !hasAscii(b, 'PK\u0001\u0002', cdStart)) continue;
    if (total === 0 && cdSize !== 0) continue;
    return { eocd: i, end: i + 22 + commentLen, cdStart, cdSize, total, zip64, delta: cdStart - cdOff, comment: ascii(b, i + 22, commentLen) };
  }
  return null;
}
function hasZ64(b, off) {
  return off >= 0 && off + 56 <= b.length && b[off] === 0x50 && b[off + 1] === 0x4b && b[off + 2] === 6 && b[off + 3] === 6;
}

// Full entry list from the central directory; falls back to a local-header
// scan when the central directory is missing (truncated / carved files).
function zipEntries(b, base = 0) {
  const warnings = [];
  const eocd = findZipEocd(b);
  const entries = [];
  if (eocd) {
    let p = eocd.cdStart;
    const limit = eocd.zip64 ? eocd.cdStart + eocd.cdSize : eocd.eocd;
    const maxPossible = Math.floor(eocd.cdSize / 46);
    if (eocd.total > maxPossible + 1) warnings.push(`central directory claims ${eocd.total} entries but has room for at most ${maxPossible}`);
    for (let k = 0; k < eocd.total && p + 46 <= Math.max(limit, p + 46) && p + 46 <= b.length; k++) {
      if (!(b[p] === 0x50 && b[p + 1] === 0x4b && b[p + 2] === 1 && b[p + 3] === 2)) {
        warnings.push(`central directory entry ${k + 1} has a bad signature; listing stopped at ${k} entries`);
        break;
      }
      const flags = u16(b, p + 8);
      const nameLen = u16(b, p + 28);
      const extraLen = u16(b, p + 30);
      const commentLen = u16(b, p + 32);
      entries.push({
        name: decodeName(b.subarray(p + 46, Math.min(b.length, p + 46 + nameLen)), flags & 0x800),
        flags, method: u16(b, p + 10), compressedSize: u32(b, p + 20), size: u32(b, p + 24),
        localOffset: u32(b, p + 42) + eocd.delta,
      });
      p += 46 + nameLen + extraLen + commentLen;
    }
    return { entries, eocd, source: 'central directory', warnings };
  }
  // local header scan
  let i = base;
  while (i + 30 <= b.length) {
    if (!(b[i] === 0x50 && b[i + 1] === 0x4b && b[i + 2] === 3 && b[i + 3] === 4)) {
      const next = indexOfAscii(b, 'PK\u0003\u0004', i + 1);
      if (next < 0) break;
      i = next;
      continue;
    }
    const flags = u16(b, i + 6);
    const method = u16(b, i + 8);
    const compSize = u32(b, i + 18);
    const nameLen = u16(b, i + 26);
    const extraLen = u16(b, i + 28);
    if (nameLen === 0 || i + 30 + nameLen > b.length) { i += 4; continue; }
    entries.push({ name: decodeName(b.subarray(i + 30, i + 30 + nameLen), flags & 0x800), flags, method, compressedSize: compSize, size: u32(b, i + 22), localOffset: i });
    const dataStart = i + 30 + nameLen + extraLen;
    i = (flags & 8) || compSize === 0xffffffff ? dataStart : dataStart + compSize;
    if (i <= dataStart - 1) i = dataStart;
  }
  if (entries.length) warnings.push('no central directory found (truncated or carved archive); entries listed from local headers');
  return { entries, eocd: null, source: 'local headers', warnings };
}

// Valid ZIP local file header at off?
function isZipLocal(b, off) {
  if (!(u8(b, off) === 0x50 && u8(b, off + 1) === 0x4b && u8(b, off + 2) === 3 && u8(b, off + 3) === 4)) return false;
  const ver = u16(b, off + 4);
  const method = u16(b, off + 8);
  const nameLen = u16(b, off + 26);
  if ((ver & 0xff) > 90 || nameLen === 0 || nameLen > 4096 || off + 30 + nameLen > b.length) return false;
  if (![0, 1, 2, 3, 4, 5, 6, 8, 9, 10, 12, 14, 18, 19, 20, 93, 95, 96, 97, 98, 99].includes(method)) return false;
  // name must not contain control characters
  for (let i = off + 30; i < off + 30 + nameLen; i++) if (b[i] < 0x20 && b[i] !== 0x09) return false;
  return true;
}

const RISKY_ENTRY = /\.(exe|dll|scr|com|pif|cpl|sys|js|jse|vbs|vbe|wsf|wsh|wsc|sct|hta|lnk|bat|cmd|ps1|psm1|iso|img|vhd|vhdx|msi|msp|msix|appx|jar|reg|url|scf|iqy|slk|one|chm|library-ms|settingcontent-ms|docm|xlsm|pptm|dotm|xlam|ppam|application|appref-ms|gadget|inf|elf|so|dylib|apk|py|sh)$/i;

function readStoredEntry(b, e, max = 256) {
  if (!e || e.method !== 0) return '';
  const off = e.localOffset;
  if (!hasAscii(b, 'PK\u0003\u0004', off)) return '';
  const start = off + 30 + u16(b, off + 26) + u16(b, off + 28);
  return ascii(b, start, Math.min(max, e.compressedSize || max));
}

const ODF_KINDS = {
  text: 'OpenDocument text (ODT)', spreadsheet: 'OpenDocument spreadsheet (ODS)', presentation: 'OpenDocument presentation (ODP)',
  graphics: 'OpenDocument drawing (ODG)', formula: 'OpenDocument formula (ODF)', database: 'OpenDocument database (ODB)',
  chart: 'OpenDocument chart (ODC)', 'text-master': 'OpenDocument master document (ODM)', 'text-template': 'OpenDocument text template (OTT)',
  'spreadsheet-template': 'OpenDocument spreadsheet template (OTS)', 'presentation-template': 'OpenDocument presentation template (OTP)',
  'graphics-template': 'OpenDocument drawing template (OTG)', 'text-web': 'OpenDocument HTML template (OTH)',
};

function classifyZip(b, zipStart = 0, howPrefix = '') {
  const z = zipEntries(b, zipStart);
  const entries = z.entries;
  const names = entries.map((e) => e.name);
  const nameSet = new Set(names);
  const has = (re) => names.some((n) => re.test(n));
  const hasName = (n) => nameSet.has(n);
  const risky = names.filter((n) => RISKY_ENTRY.test(n) && !/\/$/.test(n));
  const encrypted = entries.filter((e) => e.flags & 1);
  const aes = encrypted.some((e) => e.method === 99);
  const how = howPrefix + (z.eocd
    ? `ZIP end of central directory at ${hx(z.eocd.eocd)}${z.eocd.zip64 ? ' (ZIP64)' : ''}, ${entries.length} central directory entries`
    : `ZIP local file headers (no central directory), ${entries.length} entries`);
  const parts = [`${entries.length} entr${entries.length === 1 ? 'y' : 'ies'}`];
  if (encrypted.length) parts.push(`${encrypted.length} encrypted (${aes ? 'AES' : 'ZIP 2.0 legacy encryption'})`);
  if (risky.length) parts.push(`${risky.length} executable, script or shortcut entr${risky.length === 1 ? 'y' : 'ies'}`);
  if (z.eocd && z.eocd.zip64) parts.push('ZIP64');
  const extra = { entries: names, riskyEntries: risky, encrypted: encrypted.length > 0, warnings: z.warnings.slice(), container: 'zip' };
  const R = (id, more = {}) => {
    const r = hit(id, { ...extra, how, ...more });
    r.detail = [more.detail, parts.join(', ')].filter(Boolean).join('; ');
    return r;
  };
  // mimetype-first containers (ODF, EPUB, HWPX, iWork older)
  const mimeEntry = entries.find((e) => e.name === 'mimetype');
  const mimetype = mimeEntry ? readStoredEntry(b, mimeEntry, 128).trim() : '';
  if (mimetype === 'application/epub+zip') return R('epub', { how: `${how}; mimetype entry "${mimetype}"` });
  if (/^application\/vnd\.oasis\.opendocument\.([\w-]+)/.test(mimetype)) {
    const kind = RegExp.$1;
    const macros = has(/^Basic\/.+\.xml$/) && !has(/^Basic\/script-lc\.xml$/) ? true : has(/^Scripts\//);
    return R('odf', { type: ODF_KINDS[kind] || `OpenDocument file (${kind})`, mime: mimetype, how: `${how}; mimetype entry "${mimetype}"`, macros: macros || undefined, detail: macros ? 'contains macro (Basic / script) storage' : '' });
  }
  if (/^application\/vnd\.sun\.xml\./.test(mimetype)) return R('sxw', { mime: mimetype, how: `${how}; mimetype entry "${mimetype}"` });
  if (mimetype === 'application/hwp+zip') return R('hwpx', { how: `${how}; mimetype entry "${mimetype}"` });
  if (hasName('[Content_Types].xml')) {
    const vba = has(/(^|\/)vbaProject\.bin$/i);
    const xlm = has(/^xl\/macrosheets\//i);
    const activeX = has(/\/activeX\//i);
    const macroNote = vba ? 'contains VBA project (macros)' : xlm ? 'contains Excel 4.0 macro sheets' : '';
    const mk = (id, label, macroExt) => R(id, { type: `${label}${vba || xlm ? ' with macros' : ''}`, macros: vba || xlm, extensions: vba || xlm ? macroExt : TYPES[id].extensions, detail: [macroNote, activeX ? 'contains ActiveX controls' : ''].filter(Boolean).join(', '), how: `${how}; [Content_Types].xml present` });
    if (has(/^word\//)) return mk('ooxml_word', 'Word document (OOXML)', ['docm', 'dotm', 'docx']);
    if (has(/^xl\//)) return mk('ooxml_excel', 'Excel workbook (OOXML)', ['xlsm', 'xltm', 'xlsb', 'xlam', 'xlsx']);
    if (has(/^ppt\//)) return mk('ooxml_ppt', 'PowerPoint presentation (OOXML)', ['pptm', 'ppsm', 'potm', 'ppam', 'pptx']);
    if (has(/^visio\//)) return mk('ooxml_visio', 'Visio drawing (OOXML)', ['vsdm', 'vstm', 'vssm', 'vsdx']);
    if (hasName('AppxMetadata/AppxBundleManifest.xml')) return R('appxbundle', { how: `${how}; AppxMetadata/AppxBundleManifest.xml` });
    if (hasName('AppxManifest.xml')) return R('appx', { how: `${how}; AppxManifest.xml` });
    if (hasName('extension.vsixmanifest')) return R('vsix', { how: `${how}; extension.vsixmanifest` });
    if (has(/^[^/]+\.nuspec$/i)) return R('nupkg', { how: `${how}; .nuspec manifest` });
    if (hasName('FixedDocSeq.fdseq') || has(/^Documents\/\d+\/FixedDocument\.fdoc$/) || has(/\.fdseq$/i)) return R('xps', { how: `${how}; fixed document sequence` });
    if (hasName('3D/3dmodel.model') || has(/^3D\/.+\.model$/)) return R('3mf', { how: `${how}; 3D model part` });
    return R('ooxml', { how: `${how}; [Content_Types].xml present`, macros: vba || undefined, detail: macroNote });
  }
  if (hasName('FixedDocSeq.fdseq')) return R('xps', { how: `${how}; FixedDocSeq.fdseq` });
  if (hasName('AndroidManifest.xml') && has(/^classes\d*\.dex$/)) return R('apk', { how: `${how}; AndroidManifest.xml and classes.dex` });
  if (hasName('BundleConfig.pb') && hasName('base/manifest/AndroidManifest.xml')) return R('aab', { how: `${how}; BundleConfig.pb and base/manifest` });
  if (hasName('AndroidManifest.xml') && hasName('resources.arsc')) return R('apk', { how: `${how}; AndroidManifest.xml and resources.arsc` });
  if (has(/^Payload\/[^/]+\.app\//)) return R('ipa', { how: `${how}; Payload/*.app/` });
  if (has(/^WEB-INF\//) && (has(/^WEB-INF\/web\.xml$/) || has(/^WEB-INF\/(classes|lib)\//))) return R('war', { how: `${how}; WEB-INF/ directory` });
  if (hasName('META-INF/application.xml')) return R('ear', { how: `${how}; META-INF/application.xml` });
  if (hasName('META-INF/MANIFEST.MF') || hasName('META-INF/manifest.mf')) {
    if (hasName('manifest.json') && !has(/\.class$/)) return R('browser_ext', { how: `${how}; manifest.json with signed META-INF` });
    return R('jar', { how: `${how}; META-INF/MANIFEST.MF` });
  }
  if (has(/\.class$/) && entries.filter((e) => /\.class$/.test(e.name)).length >= names.length / 2) return R('jar', { how: `${how}; mostly .class entries`, confidence: 'medium' });
  if (has(/^[^/]+\.dist-info\/WHEEL$/)) return R('wheel', { how: `${how}; *.dist-info/WHEEL` });
  if (hasName('EGG-INFO/PKG-INFO')) return R('egg', { how: `${how}; EGG-INFO/PKG-INFO` });
  if (hasName('Index/Document.iwa') || hasName('Index.zip')) return R('iwork', { how: `${how}; Index/Document.iwa` });
  if (hasName('doc.kml')) return R('kmz', { how: `${how}; doc.kml` });
  if (has(/^[^/]+\/data\.pkl$/) || hasName('data.pkl')) return R('pytorch', { how: `${how}; data.pkl pickle entry` });
  if (names.length && names.every((n) => /\.npy$/i.test(n))) return R('npz', { how: `${how}; only .npy entries` });
  if (hasName('__main__.py')) return R('pyzip', { how: `${how}; __main__.py at the root` });
  if (hasName('manifest.json') && (has(/\.(js|html)$/i))) return R('browser_ext', { how: `${how}; manifest.json with script files at the root`, confidence: 'medium' });
  if (hasName('install.rdf')) return R('browser_ext', { how: `${how}; install.rdf` });
  return R('zip', { detail: mimetype ? `mimetype "${mimetype}"` : '' });
}

// ---------------------------------------------------------------------------
// OLE2 compound file: directory parse through the FAT (bounded)
// ---------------------------------------------------------------------------
function guidStr(b, o) {
  const h = (i) => b[o + i].toString(16).padStart(2, '0');
  return `${h(3)}${h(2)}${h(1)}${h(0)}-${h(5)}${h(4)}-${h(7)}${h(6)}-${h(8)}${h(9)}-${h(10)}${h(11)}${h(12)}${h(13)}${h(14)}${h(15)}`.toUpperCase();
}

function parseOle(b) {
  const out = { names: [], rootClsid: '', warnings: [], ok: false, sectorSize: 0, end: 0 };
  if (b.length < 512) { out.warnings.push('truncated compound file header'); return out; }
  const shift = u16(b, 0x1e);
  if (shift !== 9 && shift !== 12) { out.warnings.push(`unusual sector shift ${shift}`); return out; }
  const ss = 1 << shift;
  out.sectorSize = ss;
  const nSectors = Math.ceil((b.length - ss) / ss) + 1;
  const fatSectors = [];
  const numFat = u32(b, 0x2c);
  for (let i = 0; i < 109 && fatSectors.length < numFat; i++) {
    const s = u32(b, 0x4c + i * 4);
    if (s >= 0xfffffffa) break;
    fatSectors.push(s);
  }
  let dif = u32(b, 0x44);
  let guard = 0;
  while (dif < 0xfffffffa && fatSectors.length < numFat && guard++ < nSectors) {
    const off = (dif + 1) * ss;
    if (off + ss > b.length) break;
    for (let i = 0; i < ss / 4 - 1 && fatSectors.length < numFat; i++) {
      const s = u32(b, off + i * 4);
      if (s < 0xfffffffa) fatSectors.push(s);
    }
    dif = u32(b, off + ss - 4);
  }
  const per = ss / 4;
  const fatEntry = (s) => {
    const fs = fatSectors[Math.floor(s / per)];
    if (fs === undefined) return 0xfffffffe;
    const off = (fs + 1) * ss + (s % per) * 4;
    return off + 4 <= b.length ? u32(b, off) : 0xfffffffe;
  };
  // highest sector in use gives the expected end of the file
  let s = u32(b, 0x30);
  const seen = new Set();
  while (s < 0xfffffffa && !seen.has(s) && seen.size < nSectors) {
    seen.add(s);
    const off = (s + 1) * ss;
    if (off + ss > b.length) { out.warnings.push('directory chain runs past the end of the file'); break; }
    for (let e = 0; e < ss / 128; e++) {
      const eo = off + e * 128;
      const nameLen = u16(b, eo + 0x40);
      const type = b[eo + 0x42];
      if (!type || nameLen < 2 || nameLen > 64) continue;
      let name = '';
      for (let i = 0; i < nameLen - 2; i += 2) name += String.fromCharCode(u16(b, eo + i));
      if (type === 5 && !out.rootClsid) out.rootClsid = guidStr(b, eo + 0x50);
      out.names.push(name);
    }
    s = fatEntry(s);
  }
  if (seen.size >= nSectors) out.warnings.push('directory chain loops; listing stopped');
  out.ok = out.names.length > 0;
  return out;
}

function classifyOle(b) {
  const ole = parseOle(b);
  let names = ole.names;
  let source = 'directory entries';
  if (!ole.ok) {
    // fallback: UTF-16 names anywhere in the first megabyte
    source = 'UTF-16 names (directory unreadable)';
    names = ['WordDocument', 'Workbook', 'Book', 'PowerPoint Document', 'VisioDocument', 'Quill', '__properties_version1.0', '__substg1.0_', 'EncryptedPackage', 'FileHeader', 'BodyText', 'DestList', 'Catalog', 'VBA', '_VBA_PROJECT', 'Macros', 'Ole10Native', 'Equation Native', 'ObjectPool']
      .filter((n) => indexOfUtf16(b, n, 0, Math.min(b.length, 1 << 20)) >= 0);
  }
  const set = new Set(names);
  const has = (n) => set.has(n);
  const hasPrefix = (p) => names.some((n) => n.startsWith(p));
  const how = `OLE2 compound file header (D0CF11E0A1B11AE1), ${source}${ole.rootClsid ? `, root CLSID {${ole.rootClsid}}` : ''}`;
  const macros = (has('VBA') && (has('_VBA_PROJECT') || has('dir'))) || has('_VBA_PROJECT_CUR') || has('Macros');
  const notes = [];
  if (macros) notes.push('contains VBA project (macros)');
  if (has('Ole10Native')) notes.push('contains an embedded OLE package (Ole10Native)');
  if (has('Equation Native')) notes.push('contains an Equation Editor object');
  if (has('ObjectPool')) notes.push('contains embedded OLE objects');
  const R = (id, more = {}) => {
    const r = hit(id, { how, entries: names, warnings: ole.warnings.slice(), container: 'ole', ...more });
    r.detail = [more.detail, ...notes].filter(Boolean).join('; ');
    if (macros) r.macros = true;
    return r;
  };
  const clsid = ole.rootClsid;
  if (clsid === '000C1084-0000-0000-C000-000000000046') return R('msi');
  if (clsid === '000C1086-0000-0000-C000-000000000046') return R('msp');
  if (clsid === '000C1082-0000-0000-C000-000000000046') return R('mst');
  if (has('WordDocument')) return R('doc', { type: `Word 97-2003 document${macros ? ' with macros' : ''}` });
  if (has('Workbook') || has('Book')) return R('xls', { type: `Excel 97-2003 workbook${macros ? ' with macros' : ''}` });
  if (has('PowerPoint Document')) return R('ppt', { type: `PowerPoint 97-2003 presentation${macros ? ' with macros' : ''}` });
  if (has('VisioDocument')) return R('vsd');
  if (has('Quill')) return R('pub');
  if (has('__properties_version1.0') || hasPrefix('__substg1.0_')) return R('msg');
  if (has('EncryptedPackage')) return R('ole_encrypted', { detail: 'agile / standard encryption package' });
  if (has('FileHeader') && (has('BodyText') || has('DocInfo'))) return R('hwp');
  if (has('DestList')) return R('jumplist_auto');
  if (has('Catalog') && names.some((n) => /^\d+$/.test(n) || /^\d+_\d+$/.test(n))) return R('thumbsdb');
  // MSI streams are stored under encoded names (code points 0x3800-0x4840)
  if (names.filter((n) => n.length && n.charCodeAt(0) >= 0x3800 && n.charCodeAt(0) <= 0x4840).length >= 3) return R('msi', { how: `${how}; MSI-encoded stream names` });
  return R('ole');
}

// ---------------------------------------------------------------------------
// PE
// ---------------------------------------------------------------------------
const PE_MACHINES = {
  0x14c: 'x86', 0x8664: 'x64', 0x1c0: 'ARM', 0x1c2: 'ARM Thumb', 0x1c4: 'ARMv7 Thumb-2', 0xaa64: 'ARM64', 0xa641: 'ARM64EC', 0xa64e: 'ARM64X',
  0x200: 'IA-64', 0x166: 'MIPS R4000', 0x169: 'MIPS WCE v2', 0x266: 'MIPS16', 0x366: 'MIPS FPU', 0x1a2: 'SH3', 0x1a6: 'SH4', 0x1f0: 'PowerPC',
  0x1f1: 'PowerPC FP', 0xebc: 'EFI byte code', 0x5032: 'RISC-V 32', 0x5064: 'RISC-V 64', 0x5128: 'RISC-V 128', 0x6232: 'LoongArch 32', 0x6264: 'LoongArch 64',
  0x9041: 'M32R', 0x184: 'Alpha', 0x284: 'Alpha 64', 0x0: 'unknown machine',
};
const R2R_OS = { 0x4644: 'Apple', 0x7b79: 'Linux', 0xadc4: 'FreeBSD', 0x1993: 'NetBSD', 0x1992: 'SunOS' };
const PE_SUBSYSTEMS = { 1: 'native', 2: 'GUI', 3: 'console', 5: 'OS/2 console', 7: 'POSIX console', 8: 'native Win9x driver', 9: 'Windows CE GUI', 10: 'EFI application', 11: 'EFI boot service driver', 12: 'EFI runtime driver', 13: 'EFI ROM', 14: 'Xbox', 16: 'boot application' };

function decodePeMachine(raw) {
  if (PE_MACHINES[raw] !== undefined && raw !== 0) return { name: PE_MACHINES[raw], os: '' };
  for (const [k, os] of Object.entries(R2R_OS)) {
    const m = raw ^ Number(k);
    if (PE_MACHINES[m] && m !== 0) return { name: PE_MACHINES[m], os };
  }
  return { name: raw === 0 ? 'unknown machine' : `machine ${hx(raw, 4)}`, os: '', unknown: raw !== 0 };
}

// Parse the PE headers at `base` (offset of the MZ). Returns null if not a valid PE.
function parsePe(b, base = 0) {
  if (!(u8(b, base) === 0x4d && u8(b, base + 1) === 0x5a)) return null;
  const lf = u32(b, base + 0x3c);
  if (lf < 4 || lf > 0x10000000) return null;
  const p = base + lf;
  if (!(u8(b, p) === 0x50 && u8(b, p + 1) === 0x45 && u8(b, p + 2) === 0 && u8(b, p + 3) === 0)) return null;
  if (p + 24 > b.length) return null;
  const machineRaw = u16(b, p + 4);
  const nsec = u16(b, p + 6);
  const optSize = u16(b, p + 20);
  const chars = u16(b, p + 22);
  const opt = p + 24;
  const magic = u16(b, opt);
  if (magic !== 0x10b && magic !== 0x20b && magic !== 0x107) return null;
  const pe32p = magic === 0x20b;
  const mach = decodePeMachine(machineRaw);
  const subsystem = u16(b, opt + 68);
  const sizeOfHeaders = u32(b, opt + 60);
  const numRva = u32(b, opt + (pe32p ? 108 : 92));
  const dd = opt + (pe32p ? 112 : 96);
  const dir = (i) => (i < numRva && i < 16 && dd + i * 8 + 8 <= opt + optSize ? { rva: u32(b, dd + i * 8), size: u32(b, dd + i * 8 + 4) } : { rva: 0, size: 0 });
  const clr = dir(14);
  const cert = dir(4);
  const secs = [];
  const st = opt + optSize;
  let end = Math.min(sizeOfHeaders, Math.max(0, b.length - base));
  for (let i = 0; i < Math.min(nsec, 2000); i++) {
    const so = st + i * 40;
    if (so + 40 > b.length) break;
    const s = { name: cstr(b, so, 8), vsize: u32(b, so + 8), va: u32(b, so + 12), rawSize: u32(b, so + 16), rawPtr: u32(b, so + 20) };
    secs.push(s);
    if (s.rawSize && s.rawPtr) end = Math.max(end, s.rawPtr + s.rawSize);
  }
  let certEnd = 0;
  if (cert.rva && cert.size) certEnd = cert.rva + cert.size; // file offset for the security directory
  const imageEnd = Math.max(end, certEnd);
  const rvaToOff = (rva) => {
    for (const s of secs) if (rva >= s.va && rva < s.va + Math.max(s.vsize, s.rawSize)) return s.rawPtr + (rva - s.va);
    return rva < sizeOfHeaders ? rva : -1;
  };
  let clrFlags = 0;
  if (clr.rva && clr.size) {
    const co = rvaToOff(clr.rva);
    if (co >= 0) clrFlags = u32(b, base + co + 16);
  }
  return {
    base, lf, machineRaw, machine: mach.name, r2rOs: mach.os, machineUnknown: !!mach.unknown, nsec, chars, magic, pe32p, subsystem,
    isDll: !!(chars & 0x2000), dotnet: !!(clr.rva && clr.size), clrFlags, cert, certEnd, sections: secs, sectionsEnd: end, imageEnd,
  };
}

function classifyPe(b, pe) {
  const fmt = pe.magic === 0x107 ? 'ROM image' : pe.pe32p ? 'PE32+' : 'PE32';
  const sub = PE_SUBSYSTEMS[pe.subsystem] || (pe.subsystem ? `subsystem ${pe.subsystem}` : '');
  const how = `PE signature at e_lfanew ${hx(pe.lf)}, optional header magic ${hx(pe.magic)}${pe.r2rOs ? `, machine ${hx(pe.machineRaw, 4)} = ${pe.machine} XOR ${pe.r2rOs} ReadyToRun constant` : ''}`;
  const notes = [];
  if (pe.r2rOs) notes.push(`ReadyToRun image compiled for ${pe.r2rOs}`);
  if (pe.cert.rva && pe.cert.size) notes.push('carries an Authenticode signature block');
  const base = { how, dotnet: pe.dotnet || undefined, pe: { machine: pe.machine, subsystem: sub, sections: pe.sections.length } };
  if (hasAscii(b, 'HdrS', 0x202)) {
    return hit('linux_kernel_x86', { ...base, type: `Linux kernel image (x86 bzImage with EFI stub, ${pe.machine})`, detail: `boot protocol header "HdrS" at 0x202; ${fmt}` });
  }
  if (pe.dotnet) {
    const anyCpu = pe.machineRaw === 0x14c && (pe.clrFlags & 1) && !(pe.clrFlags & 2);
    const arch = anyCpu ? (pe.clrFlags & 0x20000 ? 'AnyCPU, 32-bit preferred' : 'AnyCPU') : pe.machine;
    const kind = pe.isDll ? 'DLL' : 'executable';
    return hit('pe_dotnet', { ...base, type: `.NET assembly (${fmt} ${kind}, ${arch})`, extensions: pe.isDll ? ['dll', 'winmd', 'exe'] : ['exe', 'dll'], detail: ['CLR runtime header present (data directory 14)', sub && `${sub} subsystem`, ...notes].filter(Boolean).join('; ') });
  }
  if (pe.subsystem >= 10 && pe.subsystem <= 13) {
    return hit('pe_efi', { ...base, type: `${sub} (${fmt}, ${pe.machine})`, detail: notes.join('; ') });
  }
  if (pe.isDll) return hit('pe_dll', { ...base, type: `${fmt} DLL (${sub ? sub + ', ' : ''}${pe.machine})`, detail: notes.join('; ') });
  if (pe.subsystem === 1) {
    const sysLike = indexOfAscii(b, 'ntoskrnl.exe', 0, Math.min(b.length, 4 << 20)) >= 0 || indexOfAscii(b, 'HAL.dll', 0, Math.min(b.length, 4 << 20)) >= 0;
    return hit('pe_driver', { ...base, type: `${fmt} ${sysLike ? 'kernel driver' : 'native executable'} (${pe.machine})`, detail: notes.join('; ') });
  }
  return hit('pe', { ...base, type: `${fmt} executable (${sub ? sub + ', ' : ''}${pe.machine})`, detail: notes.join('; ') });
}

// ---------------------------------------------------------------------------
// ELF
// ---------------------------------------------------------------------------
const ELF_MACHINES = {
  0: 'no machine', 2: 'SPARC', 3: 'x86', 4: 'm68k', 6: 'Intel 80486', 7: 'Intel 80860', 8: 'MIPS', 10: 'MIPS RS3000 LE', 15: 'PA-RISC', 18: 'SPARC32+',
  20: 'PowerPC', 21: 'PowerPC64', 22: 'S/390', 23: 'Cell SPU', 40: 'ARM', 41: 'Alpha', 42: 'SuperH', 43: 'SPARC V9', 50: 'IA-64', 62: 'x86-64',
  83: 'AVR', 87: 'NEC V850', 88: 'M32R', 92: 'OpenRISC', 93: 'ARC', 94: 'Xtensa', 105: 'MSP430', 113: 'Altera Nios II', 164: 'Qualcomm Hexagon',
  183: 'AArch64', 188: 'TILEPro', 189: 'MicroBlaze', 190: 'NVIDIA CUDA', 191: 'TILE-Gx', 220: 'Z80', 224: 'AMD GPU', 243: 'RISC-V', 247: 'eBPF', 258: 'LoongArch', 0x9026: 'Alpha',
};
const ELF_OSABI = { 0: '', 1: 'HP-UX', 2: 'NetBSD', 3: 'GNU/Linux', 6: 'Solaris', 7: 'AIX', 8: 'IRIX', 9: 'FreeBSD', 12: 'OpenBSD', 97: 'ARM', 255: 'standalone' };

function parseElf(b, base = 0) {
  if (!(u8(b, base) === 0x7f && u8(b, base + 1) === 0x45 && u8(b, base + 2) === 0x4c && u8(b, base + 3) === 0x46)) return null;
  const cls = u8(b, base + 4);
  const data = u8(b, base + 5);
  if ((cls !== 1 && cls !== 2) || (data !== 1 && data !== 2) || u8(b, base + 6) !== 1) return null;
  const le = data === 1;
  const r16 = (o) => (le ? u16(b, base + o) : u16be(b, base + o));
  const r32 = (o) => (le ? u32(b, base + o) : u32be(b, base + o));
  const r64 = (o) => (le ? u64(b, base + o) : u64be(b, base + o));
  const is64 = cls === 2;
  const type = r16(16);
  const machine = r16(18);
  const phoff = is64 ? r64(32) : r32(28);
  const shoff = is64 ? r64(40) : r32(32);
  const phentsize = r16(is64 ? 54 : 42);
  const phnum = r16(is64 ? 56 : 44);
  const shentsize = r16(is64 ? 58 : 46);
  const shnum = r16(is64 ? 60 : 48);
  if (type > 4 && type < 0xfe00) return null;
  let end = is64 ? 64 : 52;
  let interp = false;
  if (phnum && phentsize >= (is64 ? 56 : 32)) {
    end = Math.max(end, phoff + phnum * phentsize);
    for (let i = 0; i < Math.min(phnum, 4096); i++) {
      const o = phoff + i * phentsize;
      if (base + o + phentsize > b.length) break;
      const ptype = r32(o);
      if (ptype === 3) interp = true;
      const off = is64 ? r64(o + 8) : r32(o + 4);
      const fsz = is64 ? r64(o + 32) : r32(o + 16);
      if (fsz) end = Math.max(end, off + fsz);
    }
  }
  if (shnum && shentsize >= (is64 ? 64 : 40) && shoff) {
    end = Math.max(end, shoff + shnum * shentsize);
    for (let i = 0; i < Math.min(shnum, 65535); i++) {
      const o = shoff + i * shentsize;
      if (base + o + shentsize > b.length) break;
      const stype = r32(o + 4);
      const off = is64 ? r64(o + 24) : r32(o + 16);
      const sz = is64 ? r64(o + 32) : r32(o + 20);
      if (stype !== 8 && sz) end = Math.max(end, off + sz); // SHT_NOBITS occupies no file space
    }
  }
  return { is64, le, type, machine, osabi: u8(b, base + 7), interp, end, phnum, shnum };
}

function classifyElf(b, e) {
  const arch = ELF_MACHINES[e.machine] || `machine ${e.machine}`;
  const bits = e.is64 ? '64-bit' : '32-bit';
  const endian = e.le ? 'LSB' : 'MSB';
  const os = ELF_OSABI[e.osabi] !== undefined ? ELF_OSABI[e.osabi] : `OS ABI ${e.osabi}`;
  const how = `ELF magic, class ${e.is64 ? 'ELF64' : 'ELF32'}, ${e.le ? 'little' : 'big'} endian, e_type ${e.type}, e_machine ${e.machine}`;
  const detail = [os, e.type === 2 || e.type === 3 ? (e.interp ? 'dynamically linked' : 'statically linked or no interpreter') : '', `${e.phnum} program headers, ${e.shnum} section headers`].filter(Boolean).join('; ');
  if (e.type === 1) return hit('elf_obj', { how, type: `ELF ${bits} ${endian} relocatable object (${arch})`, detail });
  if (e.type === 4) return hit('elf_core', { how, type: `ELF ${bits} ${endian} core dump (${arch})`, detail });
  if (e.type === 3 && !e.interp) return hit('elf_so', { how, type: `ELF ${bits} ${endian} shared object (${arch})`, detail });
  if (e.type === 3) return hit('elf', { how, type: `ELF ${bits} ${endian} PIE executable (${arch})`, detail });
  if (e.type === 2) return hit('elf', { how, type: `ELF ${bits} ${endian} executable (${arch})`, detail });
  return hit('elf', { how, type: `ELF ${bits} ${endian} file, type ${hx(e.type, 4)} (${arch})`, detail, confidence: 'medium' });
}

// ---------------------------------------------------------------------------
// Mach-O
// ---------------------------------------------------------------------------
const MACHO_CPU = { 7: 'x86', 0x01000007: 'x86-64', 12: 'ARM', 0x0100000c: 'ARM64', 0x0200000c: 'ARM64_32', 18: 'PowerPC', 0x01000012: 'PowerPC64', 6: 'm68k', 10: 'm88k', 14: 'SPARC', 13: 'm88k' };
const MACHO_FT = { 1: 'object', 2: 'executable', 3: 'fixed VM library', 4: 'core dump', 5: 'preloaded executable', 6: 'dynamic library', 7: 'dynamic linker', 8: 'bundle', 9: 'dynamic library stub', 10: 'debug symbols (dSYM)', 11: 'kernel extension', 12: 'fileset' };

function parseMachO(b, base = 0) {
  const m = u32be(b, base);
  let le;
  let is64;
  if (m === 0xfeedface) { le = false; is64 = false; }
  else if (m === 0xfeedfacf) { le = false; is64 = true; }
  else if (m === 0xcefaedfe) { le = true; is64 = false; }
  else if (m === 0xcffaedfe) { le = true; is64 = true; }
  else return null;
  const r32 = (o) => (le ? u32(b, base + o) : u32be(b, base + o));
  const r64 = (o) => (le ? u64(b, base + o) : u64be(b, base + o));
  const cpu = r32(4);
  const ft = r32(12);
  const ncmds = r32(16);
  const sizeofcmds = r32(20);
  if (!MACHO_FT[ft] || ncmds > 100000 || sizeofcmds > 0x10000000) return null;
  let p = is64 ? 32 : 28;
  let end = p + sizeofcmds;
  let signed = false;
  for (let i = 0; i < ncmds; i++) {
    if (base + p + 8 > b.length) break;
    const cmd = r32(p);
    const size = r32(p + 4);
    if (size < 8) break;
    if (cmd === 1 || cmd === 0x19) {
      const is64c = cmd === 0x19;
      end = Math.max(end, is64c ? r64(p + 40) + r64(p + 48) : r32(p + 32) + r32(p + 36));
      const nsects = r32(p + (is64c ? 64 : 48));
      const ss = is64c ? 80 : 68;
      for (let k = 0, so = p + (is64c ? 72 : 56); k < Math.min(nsects, 1024) && so + ss <= p + size; k++, so += ss) {
        const type = r32(so + (is64c ? 64 : 56)) & 0xff;
        const off = r32(so + (is64c ? 48 : 40));
        const sz = is64c ? r64(so + 40) : r32(so + 36);
        if (off && type !== 1 && type !== 0x0c && type !== 0x12) end = Math.max(end, off + sz); // skip zerofill kinds
        const reloff = r32(so + (is64c ? 56 : 44));
        const nreloc = r32(so + (is64c ? 60 : 48));
        if (reloff && nreloc) end = Math.max(end, reloff + nreloc * 8);
      }
    } else if (cmd === 0x2) { // LC_SYMTAB
      end = Math.max(end, r32(p + 8) + r32(p + 12) * (is64 ? 16 : 12), r32(p + 16) + r32(p + 20));
    } else if (cmd === 0xb) { // LC_DYSYMTAB: indirect symbols, relocations
      end = Math.max(end, r32(p + 56) + r32(p + 60) * 4, r32(p + 64) + r32(p + 68) * 8, r32(p + 72) + r32(p + 76) * 8);
    } else if ([0x1d, 0x1e, 0x26, 0x29, 0x2b, 0x2e, 0x33, 0x34].includes(cmd)) { // linkedit_data commands
      if (cmd === 0x1d) signed = true;
      end = Math.max(end, r32(p + 8) + r32(p + 12));
    } else if (cmd === 0x22 || cmd === 0x80000022) { // LC_DYLD_INFO
      for (let k = 8; k < 48; k += 8) end = Math.max(end, r32(p + k) + r32(p + k + 4));
    }
    p += size;
  }
  return { le, is64, cpu, ft, ncmds, end, signed };
}

function parseFat(b) {
  const m = u32be(b, 0);
  if (m !== 0xcafebabe && m !== 0xcafebabf) return null;
  const is64 = m === 0xcafebabf;
  const n = u32be(b, 4);
  if (n < 1 || n > 32) return null;
  const sz = is64 ? 32 : 20;
  if (8 + n * sz > b.length) return null;
  const archs = [];
  let end = 8 + n * sz;
  for (let i = 0; i < n; i++) {
    const o = 8 + i * sz;
    const cpu = u32be(b, o);
    const off = is64 ? u64be(b, o + 8) : u32be(b, o + 8);
    const size = is64 ? u64be(b, o + 16) : u32be(b, o + 12);
    const align = u32be(b, o + (is64 ? 24 : 16));
    if (!MACHO_CPU[cpu] && !MACHO_CPU[cpu & 0xff00ffff]) return null;
    if (off < 8 + n * sz || align > 20) return null;
    archs.push({ cpu: MACHO_CPU[cpu] || hx(cpu), off, size });
    end = Math.max(end, off + size);
  }
  return { is64, archs, end };
}

// ---------------------------------------------------------------------------
// TAR
// ---------------------------------------------------------------------------
function tarChecksumOk(b, o) {
  if (o + 512 > b.length) return false;
  const field = trimEndNulOrSpace(ascii(b, o + 148, 8)).trim();
  if (!/^[0-7]{1,8}$/.test(field)) return false;
  const want = parseInt(field, 8);
  let sum = 0;
  let ssum = 0;
  for (let i = 0; i < 512; i++) {
    const c = i >= 148 && i < 156 ? 32 : b[o + i];
    sum += c;
    ssum += c > 127 ? c - 256 : c;
  }
  return (sum === want || ssum === want) && sum !== 8 * 32;
}
function tarSize(b, o) {
  if (b[o + 124] & 0x80) { // base-256
    let v = 0;
    for (let i = 1; i < 12; i++) v = v * 256 + b[o + 124 + i];
    return v;
  }
  const f = ascii(b, o + 124, 12).replace(/[\0 ]+/g, '');
  return /^[0-7]+$/.test(f) ? parseInt(f, 8) : 0;
}
function walkTar(b) {
  const names = [];
  let p = 0;
  let end = 0;
  let longName = '';
  const warnings = [];
  while (p + 512 <= b.length) {
    if (isAllZero(b, p, p + 512)) { end = Math.min(b.length, p + 1024); break; }
    if (!tarChecksumOk(b, p)) { warnings.push(`invalid header checksum at ${hx(p)}; listing stopped`); end = p; break; }
    const type = String.fromCharCode(b[p + 156] || 0x30);
    const size = tarSize(b, p);
    const prefix = hasAscii(b, 'ustar', p + 257) ? cstr(b, p + 345, 155) : '';
    if (type === 'L') longName = cstr(b, p + 512, Math.min(size, 4096));
    else if (type !== 'x' && type !== 'g' && type !== 'K') {
      names.push(longName || (prefix ? `${prefix}/` : '') + cstr(b, p, 100));
      longName = '';
    }
    p += 512 + Math.ceil(size / 512) * 512;
    end = p;
  }
  return { names, end: Math.min(end, b.length), warnings };
}

// ---------------------------------------------------------------------------
// ASN.1 DER shape recognition
// ---------------------------------------------------------------------------
function tlv(b, off, limit = b.length) {
  if (off + 2 > limit) return null;
  const tag = b[off];
  if ((tag & 0x1f) === 0x1f) return null; // high tag numbers not needed here
  let len = b[off + 1];
  let hdr = 2;
  if (len === 0x80) return { tag, len: -1, hdr, start: off + 2, end: -1 };
  if (len & 0x80) {
    const n = len & 0x7f;
    if (n > 4 || off + 2 + n > limit) return null;
    len = 0;
    for (let i = 0; i < n; i++) len = len * 256 + b[off + 2 + i];
    hdr = 2 + n;
  }
  const end = off + hdr + len;
  if (end > limit) return null;
  return { tag, len, hdr, start: off + hdr, end };
}
function children(b, node, max = 64) {
  const out = [];
  if (!node || node.len < 0) return out;
  let p = node.start;
  while (p < node.end && out.length < max) {
    const c = tlv(b, p, node.end);
    if (!c || c.len < 0) return null;
    out.push(c);
    p = c.end;
  }
  return p === node.end || out.length >= max ? out : null;
}
function oidStr(b, node) {
  if (!node || node.tag !== 0x06 || node.len < 1 || node.len > 64) return '';
  const parts = [];
  let v = 0;
  for (let i = node.start; i < node.end; i++) {
    v = v * 128 + (b[i] & 0x7f);
    if (!(b[i] & 0x80)) {
      if (!parts.length) parts.push(v < 80 ? Math.floor(v / 40) : 2, v < 80 ? v % 40 : v - 80);
      else parts.push(v);
      v = 0;
    }
  }
  return parts.join('.');
}
const intVal = (b, n) => (n && n.tag === 0x02 && n.len >= 1 && n.len <= 4 ? Array.from(b.subarray(n.start, n.end)).reduce((a, c) => a * 256 + c, 0) : -1);
const PKCS7_TYPES = { '1.2.840.113549.1.7.1': 'data', '1.2.840.113549.1.7.2': 'signedData', '1.2.840.113549.1.7.3': 'envelopedData', '1.2.840.113549.1.7.4': 'signedAndEnvelopedData', '1.2.840.113549.1.7.5': 'digestedData', '1.2.840.113549.1.7.6': 'encryptedData', '1.2.840.113549.1.9.16.1.2': 'authenticatedData' };

function findCn(b, nameNode) {
  const rdns = children(b, nameNode);
  if (!rdns) return '';
  for (const rdn of rdns) {
    const atvs = children(b, rdn) || [];
    for (const atv of atvs) {
      const kv = children(b, atv);
      if (kv && kv.length === 2 && oidStr(b, kv[0]) === '2.5.4.3') return new TextDecoder().decode(b.subarray(kv[1].start, kv[1].end));
    }
  }
  return '';
}

function classifyDer(b) {
  if (b[0] !== 0x30 || b.length < 8) return null;
  const top = tlv(b, 0);
  if (!top) return null;
  let trailing = 0;
  if (top.len < 0) {
    // BER indefinite length at the top (seen in PKCS#12 / PKCS#7 written by some tools)
    if (!(b.length >= 2 && b[b.length - 1] === 0 && b[b.length - 2] === 0)) return null;
  } else {
    trailing = b.length - top.end;
    if (trailing < 0 || (trailing > 0 && !isAllZero(b, top.end, b.length))) return null;
  }
  const how = `ASN.1 DER SEQUENCE spanning ${top.len < 0 ? 'the file (indefinite length)' : `${top.end} bytes`}`;
  if (top.len < 0) {
    const first = tlv(b, top.start);
    if (first && first.tag === 0x02 && intVal(b, first) === 3) return hit('pkcs12', { how: `${how}; version 3 then content info` });
    if (first && first.tag === 0x06 && PKCS7_TYPES[oidStr(b, first)]) return hit('pkcs7_der', { how: `${how}; content type ${PKCS7_TYPES[oidStr(b, first)]}`, detail: PKCS7_TYPES[oidStr(b, first)] });
    return null;
  }
  const ch = children(b, top);
  if (!ch || !ch.length) return null;
  const T = (i) => (ch[i] ? ch[i].tag : -1);
  if (T(0) === 0x16 && ch[0].len === 4 && /^IM(G4|4P|4M|4R)$/.test(ascii(b, ch[0].start, 4))) {
    const tag = ascii(b, ch[0].start, 4);
    return hit('img4', { how: `${how}; IA5String "${tag}" first`, type: `Apple Image4 container (${tag})`, detail: tag === 'IM4P' && ch[1] && ch[1].tag === 0x16 ? `payload type "${ascii(b, ch[1].start, Math.min(ch[1].len, 8))}"` : '' });
  }
  if (T(0) === 0x06 && PKCS7_TYPES[oidStr(b, ch[0])]) {
    const kind = PKCS7_TYPES[oidStr(b, ch[0])];
    return hit('pkcs7_der', { how: `${how}; content type OID ${oidStr(b, ch[0])} (${kind})`, detail: kind });
  }
  if (T(0) === 0x02) {
    const v = intVal(b, ch[0]);
    if (v === 3 && T(1) === 0x30) {
      const ci = children(b, ch[1]);
      if (ci && ci.length && ci[0].tag === 0x06 && oidStr(b, ci[0]).startsWith('1.2.840.113549.1.7.')) return hit('pkcs12', { how: `${how}; version 3, PKCS#7 content info` });
    }
    if (v === 0 && T(1) === 0x30 && T(2) === 0x04 && ch.length <= 4) {
      const alg = children(b, ch[1]);
      if (alg && alg.length && alg[0].tag === 0x06) return hit('pkcs8_der', { how: `${how}; version 0, algorithm ${oidStr(b, alg[0])}, private key octets`, detail: `algorithm OID ${oidStr(b, alg[0])}` });
    }
    if ((v === 0 || v === 1) && ch.length >= 9 && ch.slice(0, 9).every((c) => c.tag === 0x02)) return hit('pkcs1_der', { how: `${how}; ${ch.length} INTEGERs (modulus, exponents, primes)` });
    if (v === 1 && T(1) === 0x04 && ch.length >= 2 && ch.length <= 4 && ch.slice(2).every((c) => c.tag === 0xa0 || c.tag === 0xa1)) return hit('ec_key_der', { how: `${how}; version 1, private key octets, curve / public key` });
  }
  if (ch.length === 3 && T(0) === 0x30 && T(1) === 0x30 && T(2) === 0x03) {
    const tbs = children(b, ch[0]);
    if (tbs && tbs.length >= 3) {
      if (tbs[0].tag === 0xa0) {
        const subj = tbs[5];
        const cn = subj ? findCn(b, subj) : '';
        return hit('x509_der', { how: `${how}; signed TBSCertificate with explicit version`, detail: cn ? `subject CN=${cn}` : '' });
      }
      if (tbs[0].tag === 0x02 && intVal(b, tbs[0]) === 0 && tbs[1].tag === 0x30 && tbs[2].tag === 0x30 && tbs[3] && tbs[3].tag === 0xa0) {
        const cn = findCn(b, tbs[1]);
        return hit('csr_der', { how: `${how}; CertificationRequestInfo version 0 with attributes`, detail: cn ? `subject CN=${cn}` : '' });
      }
      let i = 0;
      if (tbs[0].tag === 0x02) i = 1;
      if (tbs[i] && tbs[i].tag === 0x30 && tbs[i + 1] && tbs[i + 1].tag === 0x30 && tbs[i + 2]) {
        if (tbs[i + 2].tag === 0x17 || tbs[i + 2].tag === 0x18) return hit('crl_der', { how: `${how}; TBSCertList with thisUpdate time`, detail: findCn(b, tbs[i + 1]) ? `issuer CN=${findCn(b, tbs[i + 1])}` : '' });
      }
      if (tbs[0].tag === 0x02 && tbs[1].tag === 0x30 && tbs[2].tag === 0x30 && tbs[3] && tbs[3].tag === 0x30) return hit('x509_der', { how: `${how}; signed TBSCertificate (version 1)` });
    }
  }
  if (ch.length === 2 && T(0) === 0x30 && (T(1) === 0x03 || T(1) === 0x04)) {
    const alg = children(b, ch[0]);
    if (alg && alg.length && alg[0].tag === 0x06) {
      const oid = oidStr(b, alg[0]);
      if (T(1) === 0x03) return hit('spki_der', { how: `${how}; AlgorithmIdentifier ${oid} and BIT STRING key`, detail: `algorithm OID ${oid}` });
      return hit('pkcs8_enc_der', { how: `${how}; encryption algorithm ${oid} and encrypted octets`, detail: `encryption OID ${oid}` });
    }
  }
  // Generic: a fully nested, length-exact DER structure.
  if (top.len >= 16 && ch.length >= 2) return hit('asn1_der', { how, confidence: 'medium', detail: `${ch.length} top-level elements` });
  return null;
}

// ---------------------------------------------------------------------------
// Small format helpers used by the signature rules
// ---------------------------------------------------------------------------
const MP3_BR = {
  '3-3': [0, 32, 64, 96, 128, 160, 192, 224, 256, 288, 320, 352, 384, 416, 448],
  '3-2': [0, 32, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320, 384],
  '3-1': [0, 32, 40, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320],
  '2-3': [0, 32, 48, 56, 64, 80, 96, 112, 128, 144, 160, 176, 192, 224, 256],
  '2-2': [0, 8, 16, 24, 32, 40, 48, 56, 64, 80, 96, 112, 128, 144, 160],
};
const MP3_SR = { 3: [44100, 48000, 32000], 2: [22050, 24000, 16000], 0: [11025, 12000, 8000] };
function mp3FrameLen(b, o) {
  if (o + 4 > b.length || b[o] !== 0xff || (b[o + 1] & 0xe0) !== 0xe0) return 0;
  const ver = (b[o + 1] >> 3) & 3;
  const layer = (b[o + 1] >> 1) & 3;
  if (ver === 1 || layer === 0) return 0;
  const bri = (b[o + 2] >> 4) & 15;
  const sri = (b[o + 2] >> 2) & 3;
  const pad = (b[o + 2] >> 1) & 1;
  if (bri === 0 || bri === 15 || sri === 3) return 0;
  const key = ver === 3 ? `3-${layer}` : layer === 3 ? '2-3' : '2-2';
  const br = MP3_BR[key][bri] * 1000;
  const sr = MP3_SR[ver][sri];
  if (layer === 3) return (Math.floor((12 * br) / sr) + pad) * 4;
  if (layer === 1 && ver !== 3) return Math.floor((72 * br) / sr) + pad;
  return Math.floor((144 * br) / sr) + pad;
}
function mp3Confirmed(b, o) {
  const l1 = mp3FrameLen(b, o);
  if (!l1) return false;
  if (o + l1 >= b.length) return o === 0 && b.length - o === l1; // single frame file
  const l2 = mp3FrameLen(b, o + l1);
  if (!l2) return false;
  if (o + l1 + l2 >= b.length) return true;
  return mp3FrameLen(b, o + l1 + l2) > 0;
}
function adtsLen(b, o) {
  if (o + 7 > b.length || b[o] !== 0xff || (b[o + 1] & 0xf6) !== 0xf0) return 0;
  if (((b[o + 2] >> 2) & 15) > 12) return 0;
  const len = ((b[o + 3] & 3) << 11) | (b[o + 4] << 3) | (b[o + 5] >> 5);
  return len >= 7 ? len : 0;
}
function adtsConfirmed(b, o) {
  const l1 = adtsLen(b, o);
  if (!l1) return false;
  if (o + l1 >= b.length) return false;
  return adtsLen(b, o + l1) > 0;
}

const PYC_VERSIONS = [
  [20121, 20121, '1.5'], [50428, 50428, '1.6'], [50823, 50823, '2.0'], [60202, 60202, '2.1'], [60717, 60717, '2.2'], [62011, 62021, '2.3'],
  [62041, 62061, '2.4'], [62071, 62131, '2.5'], [62151, 62161, '2.6'], [62171, 62211, '2.7'], [3000, 3131, '3.0'], [3140, 3151, '3.1'],
  [3160, 3180, '3.2'], [3190, 3230, '3.3'], [3250, 3310, '3.4'], [3320, 3351, '3.5'], [3360, 3379, '3.6'], [3390, 3399, '3.7'],
  [3400, 3419, '3.8'], [3420, 3429, '3.9'], [3430, 3449, '3.10'], [3450, 3499, '3.11'], [3500, 3549, '3.12'], [3550, 3599, '3.13'], [3600, 3699, '3.14'],
];

// TIFF: IFD0 tags of interest (Make, DNGVersion)
function tiffInfo(b) {
  const le = b[0] === 0x49;
  const r16 = (o) => (le ? u16(b, o) : u16be(b, o));
  const r32 = (o) => (le ? u32(b, o) : u32be(b, o));
  const ifd = r32(4);
  const out = { make: '', dng: false, entries: 0 };
  if (ifd < 8 || ifd + 2 > b.length) return out;
  const n = r16(ifd);
  out.entries = n;
  for (let i = 0; i < Math.min(n, 512); i++) {
    const e = ifd + 2 + i * 12;
    if (e + 12 > b.length) break;
    const tag = r16(e);
    if (tag === 0x010f) {
      const cnt = r32(e + 4);
      const off = cnt <= 4 ? e + 8 : r32(e + 8);
      out.make = cstr(b, off, Math.min(cnt, 64)).trim();
    } else if (tag === 0xc612) out.dng = true;
  }
  return out;
}

// OpenPGP packet sanity
const PGP_PK_ALGOS = new Set([1, 2, 3, 16, 17, 18, 19, 20, 22, 25, 26, 27, 28]);
function pgpPacket(b) {
  const t = b[0];
  if (!(t & 0x80) || b.length < 3) return null;
  let tag;
  let hl;
  let len;
  if (t & 0x40) {
    tag = t & 0x3f;
    const l1 = b[1];
    if (l1 < 192) { len = l1; hl = 2; }
    else if (l1 < 224) { len = ((l1 - 192) << 8) + b[2] + 192; hl = 3; }
    else if (l1 === 255) { len = u32be(b, 2); hl = 6; }
    else { len = -1; hl = 2; }
  } else {
    tag = (t >> 2) & 15;
    const lt = t & 3;
    hl = [2, 3, 5, 1][lt];
    len = lt === 0 ? b[1] : lt === 1 ? u16be(b, 1) : lt === 2 ? u32be(b, 1) : -1;
  }
  if (len >= 0 && hl + len > b.length) return null;
  const o = hl;
  const v = b[o];
  let kind = '';
  switch (tag) {
    case 1: if (v === 3 && len >= 12 && PGP_PK_ALGOS.has(b[o + 9])) kind = 'public-key encrypted session key (encrypted message)'; break;
    case 4: if (v === 3 && len === 13 && [1, 2, 3, 8, 9, 10, 11, 12, 14].includes(b[o + 2]) && PGP_PK_ALGOS.has(b[o + 3])) kind = 'one-pass signature (signed message)'; break;
    case 2: if (v === 4 || v === 5 || v === 6) { if ([0, 1, 2, 0x10, 0x11, 0x12, 0x13, 0x18, 0x19, 0x1f, 0x20, 0x28, 0x30, 0x40, 0x50].includes(b[o + 1]) && PGP_PK_ALGOS.has(b[o + 2]) && [1, 2, 3, 8, 9, 10, 11, 12, 14].includes(b[o + 3])) kind = 'signature'; } else if (v === 3 && b[o + 1] === 5) kind = 'signature'; break;
    case 3: if ((v === 4 || v === 5 || v === 6) && b[o + 1] >= 1 && b[o + 1] <= 13) kind = 'symmetric-key encrypted session key (passphrase encrypted message)'; break;
    case 5: case 6: case 7: case 14:
      if ((v === 4 || v === 5 || v === 6) && PGP_PK_ALGOS.has(b[o + 5]) && len >= 12) kind = { 5: 'secret key', 6: 'public key', 7: 'secret subkey', 14: 'public subkey' }[tag];
      else if (v === 3 && PGP_PK_ALGOS.has(b[o + 7])) kind = { 5: 'secret key', 6: 'public key', 7: 'secret subkey', 14: 'public subkey' }[tag];
      break;
    case 8: {
      const body = b.subarray(o + 1, Math.min(b.length, o + 1 + 8192));
      let out = null;
      if (v === 1) out = inflatePrefix('raw', body, 8192, 64);
      else if (v === 2) out = inflatePrefix('zlib', body, 8192, 64);
      else if (v === 3 && hasAscii(body, 'BZh')) kind = 'compressed data';
      if (out && out.length >= 2 && (out[0] & 0x80)) kind = 'compressed data';
      break;
    }
    case 11: if ('btul1m'.includes(String.fromCharCode(v)) && v) kind = 'literal data'; break;
    case 18: if (v === 1 || v === 2) kind = 'encrypted data (SEIPD)'; break;
    case 20: if (v === 1) kind = 'AEAD encrypted data'; break;
    default: break;
  }
  return kind ? { tag, kind, len, hl } : null;
}

// ar archive member walk
function walkAr(b) {
  const names = [];
  let p = 8;
  let longNames = '';
  const warnings = [];
  while (p + 60 <= b.length) {
    if (!(b[p + 58] === 0x60 && b[p + 59] === 0x0a)) { warnings.push(`bad member header at ${hx(p)}; listing stopped`); break; }
    let name = ascii(b, p, 16).trimEnd();
    const size = parseInt(ascii(b, p + 48, 10).trim(), 10) || 0;
    let dataOff = p + 60;
    if (name === '//') longNames = ascii(b, dataOff, Math.min(size, 1 << 20));
    else if (/^#1\/\d+$/.test(name)) { const n = parseInt(name.slice(3), 10); name = cstr(b, dataOff, n); dataOff += 0; }
    else if (/^\/\d+$/.test(name) && longNames) { const i = parseInt(name.slice(1), 10); name = longNames.slice(i).split(/\/?\n/)[0]; }
    names.push(name.replace(/\/$/, ''));
    p += 60 + size + (size & 1);
  }
  return { names, end: Math.min(p, b.length), warnings };
}

// ---------------------------------------------------------------------------
// Signature rules at offset 0 (plus fixed deeper offsets and the file tail).
// Returns a result object or null. `deep` = false for nested identification
// (appended data, decompressed prefixes) to keep that cheap.
// ---------------------------------------------------------------------------
function detect(b, deep = true) {
  const n = b.length;
  if (n < 2) return null;
  const A = (o, s) => hasAscii(b, s, o);
  const B = (o, h) => startsWith(b, bytesOf(h), o);
  const m0 = u32be(b, 0);

  // --- suffix-defined containers first (their head is arbitrary data)
  if (n >= 1024 && A(n - 512, 'koly') && u32be(b, n - 508) === 4 && u32be(b, n - 504) === 512) return hit('dmg', { how: `UDIF trailer "koly" at ${hx(n - 512)}, version 4` });
  if (n >= 1024 && (A(n - 512, 'conectix') || A(n - 511, 'conectix'))) {
    const fo = A(n - 512, 'conectix') ? n - 512 : n - 511;
    const t = u32be(b, fo + 60);
    return hit('vhd', { how: `VHD footer "conectix" at ${hx(fo)}`, detail: { 2: 'fixed disk', 3: 'dynamic disk', 4: 'differencing disk' }[t] || '' });
  }

  // --- executables
  if (b[0] === 0x4d && b[1] === 0x5a) {
    const pe = parsePe(b, 0);
    if (pe) return classifyPe(b, pe);
    if (n >= 0x40) {
      const lf = u32(b, 0x3c);
      if (lf >= 0x40 && lf + 0x40 <= n && A(lf, 'NE') && b[lf + 0x36] <= 5) {
        const os = { 1: 'OS/2', 2: 'Windows', 3: 'European DOS 4', 4: 'Windows 386', 5: 'BOSS' }[b[lf + 0x36]] || 'unknown OS';
        return hit('ne', { how: `NE signature at e_lfanew ${hx(lf)}, target OS byte ${b[lf + 0x36]}`, detail: `${os}${u16(b, lf + 0x0c) & 0x8000 ? ', library' : ''}` });
      }
      if (lf >= 0x40 && lf + 0x40 <= n && (A(lf, 'LE') || A(lf, 'LX')) && b[lf + 2] <= 1 && b[lf + 3] <= 1) {
        return hit('le', { type: `Linear executable (${ascii(b, lf, 2)})`, how: `${ascii(b, lf, 2)} signature at e_lfanew ${hx(lf)}`, detail: { 1: 'OS/2', 2: 'Windows', 3: 'DOS 4.x', 4: 'Windows 386 (VxD)' }[u16(b, lf + 10)] || '' });
      }
    }
    // MZ without a usable PE: cut-off payloads and stubs
    if (n >= 0x40) {
      const lf = u32(b, 0x3c);
      if (lf >= 0x40 && lf + 4 > n && lf < 0x100000) return hit('pe-truncated', { type: 'Truncated PE (DOS MZ header only)', confidence: 'low', how: `MZ header, e_lfanew ${hx(lf)} is past the end of the file (${n} bytes)` });
      if (lf >= 0x40 && lf + 4 <= n && A(lf, 'PE\0\0') && (lf + 24 > n || lf + 24 + u16(b, lf + 20) > n)) return hit('pe-truncated', { type: 'Truncated PE (headers cut off)', confidence: 'low', how: `PE signature at ${hx(lf)}, the file ends inside the PE headers (${n} bytes)` });
    }
    const cblp = u16(b, 2);
    const cp = u16(b, 4);
    const hdr = u16(b, 8);
    if (n >= 28 && cblp < 512 && cp > 0 && hdr >= 2 && hdr * 16 <= n + 16) return hit('mz', { how: `MZ header, ${cp} pages, header ${hdr} paragraphs, no PE/NE/LE signature`, detail: `relocations ${u16(b, 6)}` });
    // too short to hold even a DOS header: say what it starts like, not "text"
    if (n < 16) return hit('mz-stub', { type: 'Starts like an MZ executable, too short to be one', confidence: 'low', how: `MZ signature, ${n} bytes` });
    // binary data starting with MZ but no valid header (plain ASCII text starting with "MZ" falls through to text)
    let textual = true;
    for (let i = 2; i < Math.min(n, 64); i++) { const c = b[i]; if (!(c === 9 || c === 10 || c === 13 || (c >= 0x20 && c < 0x7f))) { textual = false; break; } }
    if (!textual) return hit('mz-stub', { confidence: 'low', how: n < 0x40 ? `MZ signature, ${n} bytes: shorter than a DOS header` : 'MZ signature without a valid DOS or PE header' });
  }
  if (b[0] === 0x7f && A(1, 'ELF')) {
    const e = parseElf(b, 0);
    if (e) return classifyElf(b, e);
  }
  {
    const mo = parseMachO(b, 0);
    if (mo) {
      const cpu = MACHO_CPU[mo.cpu] || `CPU ${hx(mo.cpu)}`;
      const ft = MACHO_FT[mo.ft];
      const how = `Mach-O magic ${hx(m0)}, filetype ${mo.ft} (${ft}), ${mo.ncmds} load commands`;
      if (mo.ft === 4) return hit('macho', { how, type: `Mach-O ${mo.is64 ? '64-bit' : '32-bit'} core dump (${cpu})`, family: 'data' });
      return hit('macho', { how, type: `Mach-O ${mo.is64 ? '64-bit' : '32-bit'} ${ft} (${cpu})`, detail: mo.signed ? 'has a code signature' : '' });
    }
  }
  if (m0 === 0xcafebabe || m0 === 0xcafebabf) {
    const fat = parseFat(b);
    if (fat) return hit('macho_fat', { how: `fat header ${hx(m0)} with ${fat.archs.length} architecture entries`, type: `Mach-O universal binary (${fat.archs.map((a) => a.cpu).join(', ')})`, detail: `${fat.archs.length} architectures` });
    const major = u16be(b, 6);
    if (m0 === 0xcafebabe && major >= 45 && major <= 80) {
      const java = major >= 49 ? `Java ${major - 44}` : `Java 1.${major - 44}`;
      return hit('java_class', { how: `CAFEBABE magic, class file major version ${major}`, type: `Java class file (version ${major}.${u16be(b, 4)}, ${java})` });
    }
  }
  if (A(0, 'dex\n') && b[7] === 0 && /^\d{3}$/.test(ascii(b, 4, 3))) return hit('dex', { how: `"dex\\n${ascii(b, 4, 3)}\\0" header`, type: `Android DEX bytecode (version ${ascii(b, 4, 3)})` });
  if (A(0, 'dey\n') && b[7] === 0) return hit('odex', { how: '"dey\\n" header' });
  if (A(0, 'cdex') && /^\d{3}$/.test(ascii(b, 4, 3))) return hit('cdex', { how: '"cdex" header' });
  if (A(0, 'vdex') && /^\d{3}$/.test(ascii(b, 4, 3))) return hit('vdex', { how: `"vdex${ascii(b, 4, 3)}" header` });
  if (A(0, 'oat\n') && b[7] === 0) return hit('oat', { how: '"oat\\n" header' });
  if (A(0, 'art\n') && b[7] === 0) return hit('art', { how: '"art\\n" header' });
  if (B(0, '0061736d') && n >= 8) {
    const v = u32(b, 4);
    if (v === 1 || v === 0x1000d) return hit('wasm', { how: `"\\0asm" magic, version ${v === 1 ? 1 : 'component'}`, type: v === 1 ? 'WebAssembly module' : 'WebAssembly component' });
  }
  if (b[0] === 0x1b && A(1, 'Lua') && b[4] >= 0x50 && b[4] <= 0x55) return hit('lua_bc', { how: `"\\x1bLua" header, version byte ${hx(b[4])}`, type: `Lua ${b[4] >> 4}.${b[4] & 15} bytecode` });
  if (b[0] === 0x1b && A(1, 'LJ') && (b[3] === 1 || b[3] === 2)) return hit('luajit_bc', { how: `"\\x1bLJ" header, version ${b[3]}` });
  if (n >= 16 && b[2] === 0x0d && b[3] === 0x0a && !(b[0] === 0x0a && b[1] === 0x0d)) {
    const mg = u16(b, 0);
    const v = PYC_VERSIONS.find(([lo, hi]) => mg >= lo && mg <= hi);
    const verNum = v ? parseFloat(v[2].replace(/^3\.(\d)$/, '3.0$1')) : 0;
    const codeAt = verNum >= 3.07 ? 16 : verNum >= 3.03 ? 12 : 8;
    if (v && (verNum < 3.07 || u32(b, 4) <= 3) && (b[codeAt] === 0x63 || b[codeAt] === 0xe3)) return hit('pyc', { how: `magic number ${mg} followed by \\r\\n`, type: `Python ${v[2]} bytecode` });
  }
  if (A(0, 'VZ') && n >= 40 && PE_MACHINES[u16(b, 2)] && b[4] >= 1 && b[4] <= 32 && b[5] >= 10 && b[5] <= 13 && u16(b, 6) > 0) return hit('te', { how: `"VZ" header, machine ${hx(u16(b, 2), 4)}, ${b[4]} sections, subsystem ${b[5]}`, detail: PE_MACHINES[u16(b, 2)] });
  if (n >= 28 && (B(0, 'bd86663b760d3040b70eb5519e2fc5a0') || B(0, 'edd5cb6d2de8444cbda17194199ad92a'))) return hit('uefi_capsule', { how: `capsule GUID {${guidStr(b, 0)}}, header size ${u32(b, 16)}` });
  if (n >= 64 && A(40, '_FVH') && (b[55] === 1 || b[55] === 2) && u16(b, 48) >= 56) return hit('uefi_fv', { how: `"_FVH" signature at 0x28, revision ${b[55]}`, detail: `volume length ${fmtSize(u64(b, 32))}` });
  if (A(0, '!<arch>\n') || A(0, '!<thin>\n')) {
    const ar = walkAr(b);
    const first = ar.names[0] || '';
    const how = `"!<arch>" header, first member "${first}"`;
    const extra = { entries: ar.names, warnings: ar.warnings };
    if (A(0, '!<thin>\n')) return hit('ar', { ...extra, how, type: 'Thin ar archive (GNU)' });
    if (first === 'debian-binary') return hit('deb', { ...extra, how, detail: `${ar.names.length} members` });
    if (first === '' && ar.names[1] === '') return hit('ar_coff', { ...extra, how: `${how}; two linker members (Microsoft library layout)`, detail: `${ar.names.length} members` });
    if (/^__\.SYMDEF/.test(first)) return hit('ar', { ...extra, how, type: 'Static library (BSD ar)', detail: `${ar.names.length} members` });
    return hit('ar', { ...extra, how, detail: `${ar.names.length} members` });
  }
  if (A(0, 'MSFT') && u32(b, 4) === 0x00010002) return hit('tlb', { how: '"MSFT" header, version 2.1' });
  if (A(0, 'SLTG')) return hit('tlb', { how: '"SLTG" header', type: 'COM type library (SLTG)' });
  if (A(0, 'Microsoft C/C++ MSF 7.00\r\n\x1aDS')) return hit('pdb', { how: 'MSF 7.00 superblock signature', detail: `page size ${u32(b, 32)}` });
  if (A(0, 'Microsoft C/C++ program database 2.00')) return hit('pdb', { how: 'PDB 2.00 signature', detail: 'old (2.00) format' });
  if (m0 === 0xcecaefbe && u32(b, 4) === 1) return hit('dotnet_resources', { how: 'resource manager magic 0xBEEFCACE' });
  if (A(0, 'dyld_v1 ')) return hit('dyld_cache', { how: `"dyld_v1" header, architecture "${cstr(b, 8, 8).trim()}"` });
  if (n >= 64 && A(0x38, 'ARM\x64')) return hit('linux_kernel_arm64', { how: '"ARM\\x64" magic at 0x38' });
  if (m0 === 0xd00dfeed && n >= 40 && u32be(b, 4) >= 40 && u32be(b, 20) >= 16 && u32be(b, 20) <= 17) return hit('dtb', { how: `FDT magic, version ${u32be(b, 20)}, total size ${u32be(b, 4)}` });
  if (B(0, 'dadafeca')) return hit('jimage', { how: 'jimage magic 0xCAFEDADA' });
  if (A(0, 'JM\x01\x00') && A(4, 'PK\x03\x04')) return hit('jmod', { how: '"JM" header followed by a ZIP local header' });
  if (B(0, '3f5f0300') && n >= 16 && u32(b, 12) === n) return hit('hlp', { how: 'WinHelp magic 0x00035F3F, size field matches file' });
  if (B(0, '03000800') && n >= 16 && u32(b, 4) === n) return hit('android_axml', { how: 'binary XML chunk header type 0x0003, size matches file' });
  if (B(0, '02000c00') && n >= 16 && u32(b, 4) === n) return hit('android_arsc', { how: 'resource table chunk header type 0x0002, size matches file' });
  if ((m0 === 0xfade0cc0 || m0 === 0xfade0cc1 || m0 === 0xfade0c02 || m0 === 0xfade7171) && n >= 12 && u32be(b, 4) <= n && u32be(b, 4) >= 12) return hit('codesign_blob', { how: `code signing magic ${hx(m0)}`, detail: { 0xfade0cc0: 'embedded signature superblob', 0xfade0cc1: 'detached signature', 0xfade0c02: 'code directory', 0xfade7171: 'entitlements' }[m0] });
  if (A(0, 'BOMStore') && u32be(b, 8) === 1) return hit('bomstore', { how: '"BOMStore" header, version 1' });
  if (A(0, 'NIBArchive')) return hit('nib', { how: '"NIBArchive" header' });
  if (u32(b, 0) === 4 && n >= 24 && A(16, '{"files":')) return hit('asar', { how: 'pickle size header followed by a {"files": index' });

  // --- archives and compression
  if (b[0] === 0x50 && b[1] === 0x4b) {
    const oddMethodZip = A(0, 'PK\x03\x04') && u16(b, 26) > 0 && u16(b, 26) < 1024 && isPrintableName(ascii(b, 30, u16(b, 26))) && findZipEocd(b);
    if (isZipLocal(b, 0) || oddMethodZip || (A(0, 'PK\x05\x06') && n >= 22 && u16(b, 10) === 0) || (A(0, 'PK\x07\x08') && isZipLocal(b, 4)) || (A(0, 'PK00') && isZipLocal(b, 4))) {
      return classifyZip(b, 0);
    }
  }
  if (A(0, 'Cr24') && (u32(b, 4) === 2 || u32(b, 4) === 3)) {
    const v = u32(b, 4);
    const zs = v === 2 ? 16 + u32(b, 8) + u32(b, 12) : 12 + u32(b, 8);
    if (isZipLocal(b, zs)) {
      const r = classifyZip(b, zs, `CRX version ${v} header, ZIP at ${hx(zs)}; `);
      return { ...hit('crx'), ...r, id: 'crx', type: TYPES.crx.type, mime: TYPES.crx.mime, extensions: TYPES.crx.extensions, family: 'archive' };
    }
  }
  if (B(0, '377abcaf271c') && n >= 32 && b[6] === 0) {
    if (crc32(b, 12, 32) === u32(b, 8)) {
      const end = 32 + u64(b, 12) + u64(b, 20);
      return hit('sevenzip', { how: `7z signature, format ${b[6]}.${b[7]}, start header CRC verified`, end, detail: `header at ${hxBig(32 + u64(b, 12))}` });
    }
  }
  if (A(0, 'Rar!\x1a\x07\x01\x00')) return hit('rar', { how: 'RAR 5 signature', type: 'RAR archive (version 5)' });
  if (A(0, 'Rar!\x1a\x07\x00')) return hit('rar', { how: 'RAR 1.5-4.x signature', type: 'RAR archive (version 4)' });
  if (A(0, 'RE~^')) return hit('rar_old', { how: '"RE~^" signature' });
  if (b[0] === 0x1f && b[1] === 0x8b && b[2] === 8 && n >= 18 && !(b[3] & 0xe0)) return classifyGzip(b, deep);
  if (A(0, 'BZh') && b[3] >= 0x31 && b[3] <= 0x39 && (B(4, '314159265359') || B(4, '177245385090'))) return hit('bzip2', { how: `"BZh${String.fromCharCode(b[3])}" header and block magic`, detail: `block size ${b[3] - 0x30}00 KB` });
  if (B(0, 'fd377a585a00') && n >= 12 && b[6] === 0 && b[7] <= 0x0f && crc32(b, 6, 8) === u32(b, 8)) return hit('xz', { how: 'XZ stream header, flags CRC verified', detail: { 0: 'no check', 1: 'CRC32 check', 4: 'CRC64 check', 10: 'SHA-256 check' }[b[7]] || '' });
  if (A(0, 'LZIP') && (b[4] === 0 || b[4] === 1)) return hit('lzip', { how: `"LZIP" header, version ${b[4]}` });
  if (B(0, '04224d18') && n >= 7 && (b[4] >> 6) === 1) return hit('lz4', { how: 'LZ4 frame magic 0x184D2204, FLG version 01' });
  if (B(0, '02214c18')) return hit('lz4_legacy', { how: 'LZ4 legacy magic 0x184C2102' });
  if (B(0, '28b52ffd') && n >= 6 && !(b[4] & 0x08)) return classifyZstd(b, deep);
  if ((b[0] & 0xf0) === 0x50 && B(1, '2a4d18') && n >= 8) return hit('zstd', { how: `skippable frame magic ${hx(u32(b, 0))}`, detail: `skippable frame of ${u32(b, 4)} bytes`, type: 'Zstandard / LZ4 skippable frame' });
  if (b[0] === 0x5d && b[1] === 0 && b[2] === 0 && n >= 13) {
    const dict = u32(b, 1);
    const pow = Math.log2(dict);
    const sz = u64(b, 5);
    if (dict >= 4096 && (Number.isInteger(pow) || Number.isInteger(Math.log2(dict / 3))) && (sz === 0xffffffffffffffff || u32(b, 9) === 0xffffffff || sz < 2 ** 42)) return hit('lzma', { how: `LZMA properties 0x5D, dictionary ${fmtSize(dict)}`, confidence: 'medium' });
  }
  if (b[0] === 0x1f && b[1] === 0x9d && n >= 3 && !(b[2] & 0x60) && (b[2] & 0x1f) >= 9 && (b[2] & 0x1f) <= 16) return hit('compress_z', { how: `0x1F9D magic, max code bits ${b[2] & 0x1f}` });
  if (n >= 21 && b[2] === 0x2d && b[6] === 0x2d && /^-(lh[0-9a-zd]|lz[s45]|pm[0-2])-$/.test(ascii(b, 2, 5))) return hit('lha', { how: `"${ascii(b, 2, 5)}" method id at offset 2` });
  if (b[0] === 0x60 && b[1] === 0xea && n >= 10 && u16(b, 2) > 0 && u16(b, 2) <= 2600 && b[4] >= 20) return hit('arj', { how: `ARJ header 0xEA60, basic header size ${u16(b, 2)}` });
  if (A(7, '**ACE**')) return hit('ace', { how: '"**ACE**" at offset 7' });
  if (A(0, 'MSCF') && n >= 36 && u32(b, 4) === 0 && u32(b, 12) === 0 && b[24] === 3 && b[25] === 1) {
    const size = u32(b, 8);
    return hit('cab', { how: `"MSCF" header, version 1.3, ${u16(b, 28)} files`, end: size, detail: `${u16(b, 26)} folders, ${u16(b, 28)} files` });
  }
  if (A(0, 'ISc(')) return hit('iscab', { how: '"ISc(" header' });
  if (n >= 512 && (A(257, 'ustar') || b[156] === 0 || (b[156] >= 0x30 && b[156] <= 0x7a)) && tarChecksumOk(b, 0)) {
    const t = deep ? walkTar(b) : { names: [], end: 0, warnings: [] };
    const fmt = A(257, 'ustar\0') ? 'POSIX ustar' : A(257, 'ustar  \0') ? 'GNU' : 'pre-POSIX (v7)';
    return hit('tar', { how: `TAR header checksum verified, ${fmt} format`, entries: deep ? t.names : undefined, warnings: t.warnings, end: t.end, detail: deep ? `${t.names.length} entr${t.names.length === 1 ? 'y' : 'ies'}` : '' });
  }
  if (/^07070[127]$/.test(ascii(b, 0, 6)) && /^[0-9a-fA-F]{8}$|^[0-7]{6}/.test(ascii(b, 6, 8))) return hit('cpio', { how: `"${ascii(b, 0, 6)}" header`, detail: { '070707': 'portable ASCII (odc)', '070701': 'new ASCII (newc)', '070702': 'new ASCII with CRC' }[ascii(b, 0, 6)] || '' });
  if ((B(0, 'c771') || B(0, '71c7')) && n >= 26) return hit('cpio', { how: `binary cpio magic ${hx(u16(b, 0), 4)}`, detail: 'old binary format', confidence: 'medium' });
  if (B(0, 'edabeedb') && (b[4] === 3 || b[4] === 4)) return hit('rpm', { how: `RPM lead magic, version ${b[4]}.${b[5]}`, detail: `package ${cstr(b, 10, 66)}` });
  if (A(0, 'xar!') && u16be(b, 4) >= 28 && u16be(b, 6) === 1) return hit('xar', { how: '"xar!" header, version 1' });
  if ((A(0, 'SIT!') && A(10, 'rLau')) || A(0, 'StuffIt (c)1997')) return hit('stuffit', { how: A(0, 'SIT!') ? '"SIT!" and "rLau" signature' : '"StuffIt (c)1997" signature' });
  if (A(0, 'ALZ\x01')) return hit('alz', { how: '"ALZ\\x01" header' });
  if (A(0, 'EGGA')) return hit('egg_archive', { how: '"EGGA" header' });
  if (A(0, '7kSt') || (A(0, 'zPQ') && b[3] >= 1 && b[3] <= 2 && b[4] === 1)) return hit('zpaq', { how: A(0, '7kSt') ? '"7kSt" block marker' : '"zPQ" block header' });
  if (B(0, 'ff060000') && A(4, 'sNaPpY')) return hit('snappy', { how: 'stream identifier chunk "sNaPpY"' });
  if (A(0, 'mozLz40\0')) return hit('mozlz4', { how: '"mozLz40\\0" header' });
  if (A(0, 'PACK') && (u32be(b, 4) === 2 || u32be(b, 4) === 3)) return hit('git_pack', { how: `"PACK" header, version ${u32be(b, 4)}`, detail: `${u32be(b, 8)} objects` });
  if (A(0, 'DIRC') && u32be(b, 4) >= 2 && u32be(b, 4) <= 4) return hit('git_index', { how: `"DIRC" header, version ${u32be(b, 4)}`, detail: `${u32be(b, 8)} entries` });
  if ((b[0] & 0x0f) === 8 && (b[0] >> 4) <= 7 && ((b[0] << 8) | b[1]) % 31 === 0 && !(b[1] & 0x20) && n >= 8) {
    const out = inflatePrefix('zlib', b, 4096, 4096);
    if (out.length > 0) {
      const inner = deep ? detect(out, false) : null;
      return hit('zlib', { how: `zlib header ${hx(b[0], 2)}${b[1].toString(16).padStart(2, '0')}, FCHECK valid, prefix inflates`, confidence: 'medium', detail: inner ? `contains ${inner.type}` : '', inner: inner ? inner.type : undefined });
    }
  }

  // --- documents
  if (A(0, '%PDF-')) return classifyPdf(b, 0, deep);
  if (A(0, '%FDF-')) return hit('fdf', { how: '"%FDF-" header' });
  if (B(0, 'd0cf11e0a1b11ae1') && n >= 512 && u16(b, 0x1c) === 0xfffe) return classifyOle(b);
  if (A(0, '{\\rt')) {
    const std = A(0, '{\\rtf1');
    const head = ascii(b, 0, Math.min(n, 1 << 20));
    const notes = [];
    if (!std) notes.push('non-standard header (word processors still accept it)');
    if (/\\objdata\b/.test(head)) notes.push('contains embedded OLE object data');
    if (/\\objupdate\b/.test(head)) notes.push('auto-updating object');
    return hit('rtf', { how: std ? '"{\\rtf1" header' : '"{\\rt" header', detail: notes.join('; ') });
  }
  if (B(0, 'e4525c7b8cd8a74daeb15378d02996d3')) return hit('onenote', { how: 'OneNote section file GUID' });
  if (B(0, 'a12fff43d9ef764c9ee210ea5722765f')) return hit('onenote_toc', { how: 'OneNote table of contents GUID' });
  if (A(0, 'ITSF') && u32(b, 4) === 3 && (u32(b, 8) === 0x60 || u32(b, 8) === 0x58)) return hit('chm', { how: '"ITSF" header, version 3' });
  if (A(0, '%!PS')) {
    const eps = /^%!PS-Adobe-\d\.\d EPSF/.test(ascii(b, 0, 40));
    if (A(0, '%!PS-AdobeFont')) return hit('type1', { how: '"%!PS-AdobeFont" header' });
    return hit('postscript', { how: `"${ascii(b, 0, Math.min(23, cstr(b, 0, 40).split(/[\r\n]/)[0].length))}" header`, type: eps ? 'Encapsulated PostScript (EPS)' : 'PostScript document' });
  }
  if (A(0, '%!FontType1')) return hit('type1', { how: '"%!FontType1" header' });
  if (B(0, 'c5d0d3c6')) return hit('eps_binary', { how: 'DOS EPS magic 0xC6D3D0C5' });
  if (A(0, 'AT&TFORM') && /^DJV[UMI]$/.test(ascii(b, 12, 4))) return hit('djvu', { how: `"AT&TFORM" with "${ascii(b, 12, 4)}"`, detail: ascii(b, 12, 4) === 'DJVM' ? 'multi-page' : 'single page' });
  if (n >= 68 && A(60, 'BOOKMOBI')) return hit('mobi', { how: '"BOOKMOBI" at offset 60' });
  if (n >= 68 && A(60, 'TEXtREAd')) return hit('palmdoc', { how: '"TEXtREAd" at offset 60' });
  if (b[0] === 0xff && A(1, 'WPC') && n >= 16) return hit('wordperfect', { how: '0xFF "WPC" header', detail: `product ${b[8]}, file type ${b[9]}` });
  if (A(0, 'HWP Document File')) return hit('hwp3', { how: '"HWP Document File" header' });

  // --- email
  if (B(0, '789f3e22')) return hit('tnef', { how: 'TNEF signature 0x223E9F78' });
  if (A(0, '!BDN') && A(8, 'SM')) {
    const v = u16(b, 10);
    return hit('pst', { how: `"!BDN" header, client magic "SM", version ${v}`, detail: v >= 23 ? 'Unicode format' : v === 14 || v === 15 ? 'ANSI format' : '' });
  }

  // --- images
  if (B(0, '89504e470d0a1a0a')) {
    const p = walkPng(b);
    const dims = p.width ? ` (${p.width} x ${p.height})` : '';
    if (p.apng) return hit('apng', { how: 'PNG signature, IHDR, acTL chunk before IDAT', type: `Animated PNG image${dims}`, end: p.end, detail: p.chunks });
    return hit('png', { how: `PNG signature, IHDR chunk${p.end ? `, IEND at ${hx(p.end - 12)}` : ''}`, type: `PNG image${dims}`, end: p.end, detail: p.chunks, warnings: p.warnings });
  }
  if (b[0] === 0xff && b[1] === 0xd8 && b[2] === 0xff && n >= 8 && (b[3] >= 0xc0 && b[3] <= 0xfe) && b[3] !== 0xd8 && b[3] !== 0xd9 && u16be(b, 4) >= 2 && (4 + u16be(b, 4) >= n || b[4 + u16be(b, 4)] === 0xff)) {
    const j = deep ? walkJpeg(b) : { end: 0, kind: '' };
    return hit('jpeg', { how: `JPEG SOI + marker ${hx(b[3])}${j.end ? `, EOI at ${hx(j.end - 2)}` : ''}`, end: j.end, detail: j.kind });
  }
  if (B(0, '0000000c6a5020200d0a870a')) return hit('jp2', { how: 'JP2 signature box' });
  if (B(0, 'ff4fff51')) return hit('j2k', { how: 'SOC + SIZ markers' });
  if (B(0, '0000000c4a584c200d0a870a')) return hit('jxl', { how: 'JPEG XL container signature box' });
  if (b[0] === 0xff && b[1] === 0x0a && n >= 16 && b[2] !== 0) return hit('jxl', { how: 'JPEG XL codestream marker 0xFF0A', confidence: 'medium', detail: 'bare codestream' });
  if (A(0, 'II') && b[2] === 0xbc && (b[3] === 1 || b[3] === 0)) return hit('jxr', { how: '"II" 0xBC01 header' });
  if (A(0, 'GIF87a') || A(0, 'GIF89a')) {
    const g = walkGif(b);
    return hit('gif', { how: `"${ascii(b, 0, 6)}" header${g.end ? `, trailer at ${hx(g.end - 1)}` : ''}`, type: `GIF image (${u16(b, 6)} x ${u16(b, 8)})`, end: g.end, detail: g.frames > 1 ? `${g.frames} frames (animated)` : '' });
  }
  if (A(0, 'BM') && n >= 30) {
    const size = u32(b, 2);
    const dib = u32(b, 14);
    const off = u32(b, 10);
    if ([12, 16, 40, 52, 56, 64, 108, 124].includes(dib) && u32(b, 6) === 0 && off >= 14 + dib && off <= Math.max(size, n) && (size === 0 || size >= off)) {
      const w = dib === 12 ? u16(b, 18) : u32(b, 18);
      const h = dib === 12 ? u16(b, 20) : Math.abs(u32(b, 22) | 0);
      const bpp = u16(b, dib === 12 ? 24 : 28);
      return hit('bmp', { how: `"BM" header, DIB header size ${dib}, pixel data at ${hx(off)}`, type: `BMP image (${w} x ${h}, ${bpp} bpp)`, end: size >= off ? size : 0 });
    }
  }
  if (A(0, 'IIRO') || A(0, 'IIRS') || A(0, 'MMOR')) return hit('orf', { how: `"${ascii(b, 0, 4)}" TIFF variant header` });
  if (B(0, '4949550018000000')) return hit('rw2', { how: '"IIU" TIFF variant header' });
  if (A(0, 'II*\0') || A(0, 'MM\0*')) {
    const le = b[0] === 0x49;
    const ifd = le ? u32(b, 4) : u32be(b, 4);
    if (ifd >= 8 && ifd < n) {
      if (A(8, 'CR') && b[10] === 2) return hit('cr2', { how: 'TIFF header with "CR" version 2 at offset 8' });
      const t = tiffInfo(b);
      const how = `TIFF ${le ? 'little' : 'big'}-endian header, IFD0 at ${hx(ifd)} with ${t.entries} entries`;
      if (t.dng) return hit('dng', { how: `${how}; DNGVersion tag`, detail: t.make ? `camera make ${t.make}` : '' });
      const mk = t.make.toUpperCase();
      if (mk.startsWith('NIKON')) return hit('nef', { how: `${how}; Make "${t.make}"` });
      if (mk.startsWith('SONY')) return hit('arw', { how: `${how}; Make "${t.make}"` });
      if (mk.startsWith('PENTAX') || mk.startsWith('RICOH')) return hit('pef', { how: `${how}; Make "${t.make}"` });
      if (mk.startsWith('CANON')) return hit('cr2', { how: `${how}; Make "${t.make}"`, confidence: 'medium' });
      if (t.entries >= 1 && t.entries <= 1000) return hit('tiff', { how, detail: t.make ? `camera make ${t.make}` : '' });
    }
  }
  if ((B(0, '49492b00') && u16(b, 4) === 8) || (B(0, '4d4d002b') && u16be(b, 4) === 8)) return hit('bigtiff', { how: 'BigTIFF header (version 43, offset size 8)' });
  if (A(0, 'FUJIFILMCCD-RAW')) return hit('raf', { how: '"FUJIFILMCCD-RAW" header' });
  if (A(0, 'II\x1a\0\0\0HEAPCCDR')) return hit('crw', { how: '"HEAPCCDR" CIFF header' });
  if ((B(0, '00000100') || B(0, '00000200')) && n >= 22) {
    const r = classifyIco(b);
    if (r) return r;
  }
  if (A(0, 'icns') && u32be(b, 4) <= n && u32be(b, 4) >= 8 && /^[\x20-\x7e]{4}$/.test(ascii(b, 8, 4))) return hit('icns', { how: '"icns" header, size field fits the file', end: u32be(b, 4) });
  if (A(0, '8BPS') && (u16be(b, 4) === 1 || u16be(b, 4) === 2) && isAllZero(b, 6, 12)) return hit('psd', { how: `"8BPS" header, version ${u16be(b, 4)}`, type: u16be(b, 4) === 2 ? 'Photoshop large document (PSB)' : `Photoshop document (${u32be(b, 18)} x ${u32be(b, 14)})` });
  if (A(0, 'gimp xcf ')) return hit('xcf', { how: `"gimp xcf" header, version "${cstr(b, 9, 4)}"` });
  if (A(0, 'DDS ') && u32(b, 4) === 124) return hit('dds', { how: '"DDS " header, header size 124' });
  if (b[0] === 0x0a && [0, 2, 3, 4, 5].includes(b[1]) && b[2] <= 1 && [1, 2, 4, 8].includes(b[3]) && n >= 128 && u16(b, 8) >= u16(b, 4) && u16(b, 10) >= u16(b, 6) && b[64] === 0 && b[65] >= 1 && b[65] <= 4) return hit('pcx', { how: `PCX header, version ${b[1]}, ${b[3]} bpp, ${b[65]} planes` });
  if (u32(b, 0) === 1 && n >= 88 && A(40, ' EMF')) return hit('emf', { how: 'EMR_HEADER record with " EMF" signature' });
  if (B(0, 'd7cdc69a')) return hit('wmf', { how: 'placeable WMF key 0x9AC6CDD7' });
  if ((u16(b, 0) === 1 || u16(b, 0) === 2) && u16(b, 2) === 9 && (u16(b, 4) === 0x300 || u16(b, 4) === 0x100) && n >= 18) return hit('wmf', { how: `WMF header, version ${hx(u16(b, 4), 4)}`, confidence: 'medium' });
  if (B(0, '762f3101') && b[4] === 2) return hit('exr', { how: 'OpenEXR magic, version 2' });
  if (A(0, 'qoif') && n >= 14 && u32be(b, 4) > 0 && u32be(b, 8) > 0 && (b[12] === 3 || b[12] === 4) && b[13] <= 1) return hit('qoi', { how: '"qoif" header', type: `QOI image (${u32be(b, 4)} x ${u32be(b, 8)})` });
  if (A(0, 'SIMPLE  =') && /^SIMPLE  = +T/.test(ascii(b, 0, 80))) return hit('fits', { how: '"SIMPLE  = T" header card' });
  if (A(0, '#?RADIANCE') || A(0, '#?RGBE')) return hit('hdr', { how: `"${cstr(b, 0, 10).split('\n')[0]}" header` });
  if (b[0] === 0x50 && b[1] >= 0x31 && b[1] <= 0x37 && n >= 8) {
    const head = ascii(b, 0, 128);
    if (/^P[1-6]\s+(#[^\n]*\n\s*)*\d+\s+(#[^\n]*\n\s*)*\d+\s/.test(head) || /^P7\s*\n(WIDTH|HEIGHT|DEPTH|MAXVAL|TUPLTYPE|#)/.test(head)) return hit('pnm', { how: `"${ascii(b, 0, 2)}" header with dimensions`, type: { 1: 'PBM image (ASCII)', 2: 'PGM image (ASCII)', 3: 'PPM image (ASCII)', 4: 'PBM image', 5: 'PGM image', 6: 'PPM image', 7: 'PAM image' }[b[1] - 0x30] });
  }

  // --- RIFF family
  if ((A(0, 'RIFF') || A(0, 'RIFX') || A(0, 'RF64')) && n >= 12 && /^[\x20-\x7e]{4}$/.test(ascii(b, 8, 4))) {
    const form = ascii(b, 8, 4);
    const size = A(0, 'RIFX') ? u32be(b, 4) : u32(b, 4);
    const end = A(0, 'RF64') ? 0 : size + 8 + (size & 1);
    const how = `"${ascii(b, 0, 4)}" header, form type "${form}", size ${size}`;
    const m = { WAVE: 'wav', 'AVI ': 'avi', WEBP: 'webp', ACON: 'ani', RMID: 'rmid', sfbk: 'sf2', 'DLS ': 'dls', CDXA: 'cdxa', AVIX: 'avi' }[form];
    if (m === 'webp') return hit('webp', { how: `${how}, chunk "${ascii(b, 12, 4)}"`, end, detail: { 'VP8 ': 'lossy', VP8L: 'lossless', VP8X: 'extended' }[ascii(b, 12, 4)] || '' });
    if (m === 'wav') {
      const fmtTag = A(12, 'fmt ') ? u16(b, 20) : 0;
      return hit('wav', { how, end, detail: fmtTag ? `${{ 1: 'PCM', 3: 'IEEE float', 6: 'A-law', 7: 'mu-law', 0x11: 'IMA ADPCM', 0x55: 'MP3', 0xfffe: 'extensible' }[fmtTag] || `format ${hx(fmtTag, 4)}`}, ${u16(b, 22)} channels, ${u32(b, 24)} Hz` : '' });
    }
    if (m) return hit(m, { how, end });
    return hit('riff', { how, type: `RIFF container (${form.trim()})`, end });
  }
  if (A(0, 'FORM') && n >= 12) {
    const form = ascii(b, 8, 4);
    const end = u32be(b, 4) + 8;
    if (form === 'AIFF' || form === 'AIFC') return hit('aiff', { how: `IFF "FORM" with "${form}"`, end, type: form === 'AIFC' ? 'AIFF-C audio' : 'AIFF audio' });
    if (['ILBM', '8SVX', 'ANIM', 'PBM ', 'ACBM', 'RGBN'].includes(form)) return hit('iff', { how: `IFF "FORM" with "${form}"`, type: `IFF ${form.trim()}`, end });
  }

  // --- audio and video
  if (A(0, 'ID3') && b[3] >= 2 && b[3] <= 4 && n >= 10 && (b[6] | b[7] | b[8] | b[9]) < 0x80) {
    const size = ((b[6] << 21) | (b[7] << 14) | (b[8] << 7) | b[9]) + 10 + (b[5] & 0x10 ? 10 : 0);
    let inner = 'audio';
    let id = 'id3';
    let o = size;
    while (o < n && o < size + 4096 && b[o] === 0) o++;
    if (mp3FrameLen(b, o)) { inner = 'MP3 audio'; id = 'mp3'; }
    else if (A(o, 'fLaC')) { inner = 'FLAC audio'; id = 'flac'; }
    else if (adtsLen(b, o)) { inner = 'AAC audio (ADTS)'; id = 'aac'; }
    return hit(id, { how: `ID3v2.${b[3]} tag of ${size} bytes${id !== 'id3' ? `, ${inner} frame follows` : ''}`, type: `${id === 'id3' ? 'Audio' : inner} with ID3v2.${b[3]} tag` });
  }
  if (b[0] === 0xff && (b[1] & 0xe0) === 0xe0) {
    if ((b[1] & 0x06) && mp3Confirmed(b, 0)) {
      const layer = 4 - ((b[1] >> 1) & 3);
      const ver = { 3: '1', 2: '2', 0: '2.5' }[(b[1] >> 3) & 3];
      return hit('mp3', { how: 'consecutive MPEG audio frame headers', type: layer === 3 ? 'MP3 audio' : `MPEG-${ver} audio layer ${layer}`, detail: `MPEG-${ver} layer ${layer}` });
    }
    if (adtsConfirmed(b, 0)) return hit('aac', { how: 'consecutive ADTS frame headers' });
  }
  if (A(0, 'fLaC') && n >= 8 && (b[4] & 0x7f) === 0 && (u32be(b, 4) & 0xffffff) === 34) return hit('flac', { how: '"fLaC" marker followed by STREAMINFO block' });
  if (A(0, 'OggS') && b[4] === 0 && n >= 28) {
    const segs = b[26];
    const p = 27 + segs;
    const how = '"OggS" page header, version 0';
    if (b[p] === 1 && A(p + 1, 'vorbis')) return hit('vorbis', { how: `${how}, Vorbis identification header` });
    if (A(p, 'OpusHead')) return hit('opus', { how: `${how}, OpusHead packet` });
    if (b[p] === 0x80 && A(p + 1, 'theora')) return hit('theora', { how: `${how}, Theora identification header` });
    if (A(p, 'Speex   ')) return hit('speex', { how: `${how}, Speex header` });
    if (A(p, '\x7fFLAC') || A(p, 'fLaC')) return hit('ogg_flac', { how: `${how}, FLAC mapping header` });
    return hit('ogg', { how, detail: A(p, 'fishead') ? 'skeleton stream first' : '' });
  }
  if (A(0, 'MThd') && u32be(b, 4) === 6 && u16be(b, 8) <= 2) return hit('midi', { how: `"MThd" header, format ${u16be(b, 8)}, ${u16be(b, 10)} tracks` });
  if (A(0, '.snd') && u32be(b, 4) >= 24 && u32be(b, 12) >= 1 && u32be(b, 12) <= 27) return hit('au', { how: `".snd" header, encoding ${u32be(b, 12)}` });
  if (A(0, '#!AMR\n') || A(0, '#!AMR-WB\n') || A(0, '#!AMR_MC1.0\n')) return hit('amr', { how: `"${cstr(b, 0, 12).trim()}" header`, type: A(0, '#!AMR-WB') ? 'AMR wideband audio' : 'AMR audio' });
  if (A(0, 'caff') && u16be(b, 4) === 1) return hit('caf', { how: '"caff" header, version 1' });
  if (A(0, 'wvpk') && u16(b, 8) >= 0x402 && u16(b, 8) <= 0x410) return hit('wavpack', { how: `"wvpk" block header, version ${hx(u16(b, 8), 4)}` });
  if (A(0, 'MAC ') && u16(b, 4) >= 3800 && u16(b, 4) <= 4200) return hit('ape', { how: `"MAC " header, version ${u16(b, 4)}` });
  if (A(0, 'MPCK') || (A(0, 'MP+') && (b[3] & 0x0f) >= 7)) return hit('musepack', { how: `"${ascii(b, 0, A(0, 'MPCK') ? 4 : 3)}" header` });
  if (A(0, 'DSD ') && u64(b, 4) === 28) return hit('dsf', { how: '"DSD " chunk of size 28' });
  if (B(0, '3026b2758e66cf11a6d900aa0062ce6c')) {
    const win = Math.min(n, 65536);
    const vid = indexOfBytes(b, bytesOf('c0ef19bc4d5bcf11a8fd00805f5c442b'), 0, win) >= 0;
    const aud = indexOfBytes(b, bytesOf('409e69f84d5bcf11a8fd00805f5c442b'), 0, win) >= 0;
    const how = 'ASF header object GUID';
    if (vid) return hit('wmv', { how: `${how}, video stream properties` });
    if (aud) return hit('wma', { how: `${how}, audio stream properties only` });
    return hit('asf', { how });
  }
  if (n >= 12 && A(4, 'ftyp')) {
    const size = u32be(b, 0);
    if (size >= 8 && (size <= n || n >= 16)) return classifyIsoBmff(b);
  }
  if (n >= 16 && ['moov', 'mdat', 'wide', 'free', 'skip', 'pnot'].includes(ascii(b, 4, 4))) {
    const s1 = u32be(b, 0);
    if (s1 >= 8 && s1 < n) {
      const t2 = ascii(b, s1 + 4, 4);
      if (['moov', 'mdat', 'wide', 'free', 'skip', 'pnot', 'udta', 'PICT', 'uuid'].includes(t2)) return hit('mov', { how: `top-level atoms "${ascii(b, 4, 4)}" then "${t2}"`, confidence: 'medium' });
    } else if (s1 === n && ascii(b, 4, 4) === 'moov') return hit('mov', { how: 'single top-level "moov" atom spanning the file', confidence: 'medium' });
  }
  if (B(0, '1a45dfa3')) {
    const head = ascii(b, 0, Math.min(n, 64));
    if (head.includes('webm')) return hit('webm', { how: 'EBML header, DocType "webm"' });
    if (head.includes('matroska')) return hit('mkv', { how: 'EBML header, DocType "matroska"' });
    return hit('mkv', { how: 'EBML header', type: 'EBML container (Matroska family)', confidence: 'medium' });
  }
  if (A(0, 'FLV') && b[3] === 1 && n >= 9 && !(b[4] & 0xfa) && u32be(b, 5) === 9) return hit('flv', { how: '"FLV" header, version 1, header size 9', detail: [b[4] & 4 ? 'audio' : '', b[4] & 1 ? 'video' : ''].filter(Boolean).join(' + ') });
  if (B(0, '000001ba') && n >= 14 && ((b[4] & 0xc4) === 0x44 || (b[4] & 0xf1) === 0x21)) return hit('mpeg_ps', { how: `pack start code 0x000001BA (${(b[4] & 0xc4) === 0x44 ? 'MPEG-2' : 'MPEG-1'} pack header)` });
  if (B(0, '000001b3') && n >= 12 && (u16be(b, 4) >> 4) > 0) return hit('mpeg_video', { how: 'sequence header start code 0x000001B3', detail: `${u16be(b, 4) >> 4} x ${u16be(b, 5) & 0xfff}` });
  if (b[0] === 0x47 && n >= 188 * 2 && b[188] === 0x47 && (n < 188 * 3 || b[376] === 0x47) && (n < 188 * 4 || b[564] === 0x47)) return hit('mpeg_ts', { how: 'sync byte 0x47 at 188-byte packet intervals' });
  if (b[4] === 0x47 && n >= 192 * 3 && b[196] === 0x47 && b[388] === 0x47) return hit('mpeg_ts', { how: 'sync byte 0x47 at 192-byte (M2TS) packet intervals', type: 'MPEG transport stream (M2TS)' });
  if ((A(0, 'FWS') || A(0, 'CWS') || A(0, 'ZWS')) && b[3] >= 1 && b[3] <= 60 && u32(b, 4) >= 8) {
    const c = { F: 'uncompressed', C: 'zlib compressed', Z: 'LZMA compressed' }[ascii(b, 0, 1)];
    return hit('swf', { how: `"${ascii(b, 0, 3)}" header, version ${b[3]}`, detail: `${c}, uncompressed length ${u32(b, 4)}`, end: A(0, 'FWS') ? u32(b, 4) : 0 });
  }
  if (A(0, '.RMF') && u32be(b, 4) >= 18) return hit('realmedia', { how: '".RMF" header' });

  // --- databases and stores
  if (A(0, 'SQLite format 3\0')) {
    const ps = u16be(b, 16) === 1 ? 65536 : u16be(b, 16);
    const pages = u32be(b, 28);
    const valid = u32be(b, 24) === u32be(b, 92);
    return hit('sqlite', { how: `"SQLite format 3" header, page size ${ps}`, detail: valid && pages ? `${pages} pages` : '', end: valid && pages && ps ? ps * pages : 0 });
  }
  if ((m0 === 0x377f0682 || m0 === 0x377f0683) && u32be(b, 4) === 3007000) return hit('sqlite_wal', { how: `WAL magic ${hx(m0)}, version 3007000` });
  if (B(0, 'd9d505f920a163d7')) return hit('sqlite_journal', { how: 'rollback journal magic' });
  if (n >= 16 && u32(b, 4) === 0x89abcdef) return hit('ese', { how: 'ESE header signature 0x89ABCDEF at offset 4', detail: `format ${hx(u32(b, 8))}${u32(b, 12) === 1 ? ', streaming file' : ''}` });
  if (A(0, 'regf') && n >= 32 && u32(b, 20) === 1 && u32(b, 24) >= 1 && u32(b, 24) <= 6) {
    const ft = u32(b, 28);
    let embedded = '';
    for (let i = 0; i < 64; i += 2) { const c = u16(b, 48 + i); if (!c) break; embedded += String.fromCharCode(c); }
    if (ft === 1 || ft === 2 || ft === 6) return hit('regf_log', { how: `"regf" header, file type ${ft} (transaction log)`, detail: embedded ? `hive ${embedded}` : '' });
    return hit('regf', { how: `"regf" header, version 1.${u32(b, 24)}`, detail: [embedded ? `hive ${embedded}` : '', A(4096, 'hbin') ? 'first hive bin at 0x1000' : ''].filter(Boolean).join('; ') });
  }
  if (A(0, 'CREG') && u16(b, 4) >= 1) return hit('creg', { how: '"CREG" header' });
  if (A(0, 'PReg') && u32(b, 4) === 1) return hit('reg_pol', { how: '"PReg" header, version 1' });
  if (B(0, '00010000') && (A(4, 'Standard Jet DB') || A(4, 'Standard ACE DB'))) return hit('access', { how: `"${ascii(b, 4, 15)}" header`, type: A(4, 'Standard ACE DB') ? 'Microsoft Access database (ACCDB)' : 'Microsoft Access database (MDB)' });
  if (n >= 24 && A(16, 'T-DB')) return hit('realm', { how: '"T-DB" mnemonic at offset 16' });
  if (B(0, '03d9a29a67fb4bb5') || B(0, '03d9a29a65fb4bb5')) return hit('keepass', { how: `KeePass signature${b[4] === 0x65 ? ' (1.x)' : `, version ${u16(b, 10)}.${u16(b, 8)}`}`, type: b[4] === 0x65 ? 'KeePass 1.x password database' : 'KeePass password database (KDBX)' });
  if (A(0, 'kych') && u32be(b, 4) === 0x00010000) return hit('keychain', { how: '"kych" header, version 1.0' });
  if (n >= 12 && A(8, 'KBXf') && b[4] === 1) return hit('gpg_keybox', { how: '"KBXf" first blob' });
  if (B(0, '00000001') && A(4, 'Bud1')) return hit('ds_store', { how: '"Bud1" buddy allocator header' });
  if ((B(0, '00051607') || B(0, '00051600')) && (u32be(b, 4) === 0x00020000 || u32be(b, 4) === 0x00010000)) return hit('appledouble', { how: `${b[3] === 7 ? 'AppleDouble' : 'AppleSingle'} magic, version ${u32be(b, 4) >> 16}`, type: b[3] === 7 ? 'AppleDouble resource data' : 'AppleSingle file' });
  if (A(0, 'LPKSHHRH')) return hit('journald', { how: '"LPKSHHRH" header' });
  if (n >= 20) {
    for (const le of [true, false]) {
      const mg = le ? u32(b, 12) : u32be(b, 12);
      const ver = le ? u32(b, 16) : u32be(b, 16);
      const kind = { 0x00061561: 'hash', 0x00053162: 'btree', 0x00042253: 'queue', 0x00040988: 'log' }[mg];
      if (kind && ver >= 2 && ver <= 12) return hit('bdb', { how: `${kind} magic ${hx(mg)} at offset 12 (${le ? 'little' : 'big'} endian), version ${ver}`, type: `Berkeley DB (${kind})` });
    }
  }
  if (n > 32 && [0x02, 0x03, 0x04, 0x05, 0x30, 0x31, 0x32, 0x43, 0x63, 0x83, 0x8b, 0xcb, 0xf5, 0xfb].includes(b[0])) {
    const mo = b[2];
    const d = b[3];
    const recs = u32(b, 4);
    const hsz = u16(b, 8);
    const rsz = u16(b, 10);
    if (mo >= 1 && mo <= 12 && d >= 1 && d <= 31 && hsz >= 33 && rsz > 0 && hsz < n && b[hsz - 1] === 0x0d) {
      const expect = hsz + recs * rsz;
      if (expect === n || expect + 1 === n) return hit('dbase', { how: `xBase header version ${hx(b[0], 2)}, ${recs} records of ${rsz} bytes, size matches`, detail: `last update ${1900 + b[1]}-${String(mo).padStart(2, '0')}-${String(d).padStart(2, '0')}` });
    }
  }

  // --- system and forensic artefacts
  if (A(0, 'ElfFile\0')) return hit('evtx', { how: '"ElfFile" header', detail: `version ${u16(b, 38)}.${u16(b, 36)}` });
  if (A(0, 'ElfChnk\0')) return hit('evtx', { how: '"ElfChnk" chunk header', type: 'Windows event log chunk (EVTX)' });
  if (u32(b, 0) === 0x30 && A(4, 'LfLe')) return hit('evt', { how: '"LfLe" header record' });
  if (A(4, 'SCCA') && [17, 23, 26, 30, 31].includes(u32(b, 0))) return hit('prefetch', { how: `"SCCA" signature, version ${u32(b, 0)}`, detail: `executable ${(() => { let s = ''; for (let i = 0; i < 60; i += 2) { const c = u16(b, 16 + i); if (!c) break; s += String.fromCharCode(c); } return s; })()}` });
  if (A(0, 'MAM') && (b[3] === 0x04 || b[3] === 0x84)) return hit('prefetch_mam', { how: '"MAM\\x04" compressed header', detail: `decompressed size ${u32(b, 4)}` });
  if (u32(b, 0) === 0x4c && B(4, '0114020000000000c000000000000046')) return hit('lnk', { how: 'header size 0x4C and shell link CLSID' });
  if (n >= 24 && u32(b, 0) === 2 && B(n - 4, 'abfbbfba')) return hit('jumplist_custom', { how: 'version 2 header and 0xBABFFBAB footer' });
  if (A(0, 'MDMP') && u16(b, 4) === 0xa793) return hit('minidump', { how: '"MDMP" signature, version 0xA793', detail: `${u32(b, 8)} streams` });
  if (A(0, 'PAGEDUMP') || A(0, 'PAGEDU64')) return hit('kernel_dump', { how: `"${ascii(b, 0, 8)}" header`, detail: A(0, 'PAGEDU64') ? '64-bit' : '32-bit' });
  if ((A(0, 'HIBR') || A(0, 'hibr') || A(0, 'WAKE') || A(0, 'wake')) && n >= 4096 && n % 4096 === 0) return hit('hiberfil', { how: `"${ascii(b, 0, 4)}" header, page aligned`, confidence: 'medium' });
  if ((m0 === 0xa1b2c3d4 || m0 === 0xd4c3b2a1 || m0 === 0xa1b23c4d || m0 === 0x4d3cb2a1) && n >= 24) {
    const le = m0 === 0xd4c3b2a1 || m0 === 0x4d3cb2a1;
    const maj = le ? u16(b, 4) : u16be(b, 4);
    if (maj === 2) return hit('pcap', { how: `pcap magic ${hx(m0)}, version 2.${le ? u16(b, 6) : u16be(b, 6)}`, detail: `${m0 === 0xa1b23c4d || m0 === 0x4d3cb2a1 ? 'nanosecond' : 'microsecond'} timestamps, link type ${le ? u32(b, 20) : u32be(b, 20)}` });
  }
  if (B(0, '0a0d0d0a') && (B(8, '4d3c2b1a') || B(8, '1a2b3c4d'))) return hit('pcapng', { how: 'section header block with byte-order magic' });
  if (A(0, 'GMBU') || A(0, 'RTSS')) return hit('netmon', { how: `"${ascii(b, 0, 4)}" header`, detail: A(0, 'GMBU') ? 'version 2.x' : 'version 1.x' });
  if (A(0, 'snoop\0\0\0') && u32be(b, 8) === 2) return hit('snoop', { how: '"snoop" header, version 2' });
  if ((A(0, 'CMMM') || A(0, 'IMMM')) && u32(b, 4) >= 20 && u32(b, 4) <= 40) return hit('thumbcache', { how: `"${ascii(b, 0, 4)}" header, version ${u32(b, 4)}`, detail: A(0, 'IMMM') ? 'index file' : '' });
  if (A(0, 'FILE') && (u16(b, 4) === 0x30 || u16(b, 4) === 0x2a) && (u16(b, 6) === 3 || u16(b, 6) === 9) && n >= 1024) return hit('ntfs_mft', { how: `"FILE" record header, update sequence at ${hx(u16(b, 4))}`, detail: n >= 2048 && A(1024, 'FILE') ? 'multiple 1 KB records' : '' });
  if (B(0, '01000000d08c9ddf0115d1118c7a00c04fc297eb')) return hit('dpapi', { how: 'version 1 and DPAPI provider GUID {DF9D8CD0-1501-11D1-8C7A-00C04FC297EB}' });
  if (u32(b, 0) === 0xabcd && n >= 16 && u32(b, n - 4) === 0xdcba) return hit('wmi_mapping', { how: 'mapping signature 0xABCD and footer 0xDCBA', confidence: 'medium' });

  // --- crypto and key material
  if (B(0, 'feedfeed') && (u32be(b, 4) === 1 || u32be(b, 4) === 2)) return hit('jks', { how: `JKS magic 0xFEEDFEED, version ${u32be(b, 4)}`, detail: `${u32be(b, 8)} entries` });
  if (B(0, 'cececece') && (u32be(b, 4) === 1 || u32be(b, 4) === 2)) return hit('jceks', { how: `JCEKS magic 0xCECECECE, version ${u32be(b, 4)}`, detail: `${u32be(b, 8)} entries` });
  if ((u32be(b, 0) === 1 || u32be(b, 0) === 2) && u32be(b, 4) === 20 && n >= 40 && u32be(b, 28) >= 64 && u32be(b, 28) <= 65536) return hit('bks', { how: `version ${u32be(b, 0)}, 20-byte salt, iteration count ${u32be(b, 28)}`, confidence: 'medium' });
  if (B(0, '4c554b53babe') && (u16be(b, 6) === 1 || u16be(b, 6) === 2)) return hit('luks', { how: `"LUKS\\xBA\\xBE" header, version ${u16be(b, 6)}`, detail: u16be(b, 6) === 1 ? `cipher ${cstr(b, 8, 32)}-${cstr(b, 40, 32)}` : '' });
  if (A(0, 'age-encryption.org/v1\n')) return hit('age', { how: '"age-encryption.org/v1" header' });
  if (A(0, 'openssh-key-v1\0')) return hit('openssh_key', { how: '"openssh-key-v1" binary header', detail: `cipher ${(() => { const l = u32be(b, 15); return l < 64 ? ascii(b, 19, l) : '?'; })()}` });

  // --- fonts
  if ((B(0, '00010000') || A(0, 'true') || A(0, 'OTTO') || A(0, 'typ1')) && n >= 12) {
    const nt = u16be(b, 4);
    const sr = u16be(b, 6);
    if (nt >= 1 && nt <= 100 && sr === 16 * 2 ** Math.floor(Math.log2(nt)) && /^[\x20-\x7e]{4}$/.test(ascii(b, 12, 4))) {
      return hit(A(0, 'OTTO') ? 'otf' : 'ttf', { how: `sfnt version ${A(0, 'OTTO') ? '"OTTO"' : A(0, 'true') ? '"true"' : '0x00010000'}, ${nt} tables, consistent searchRange` });
    }
  }
  if (A(0, 'ttcf') && (u32be(b, 4) === 0x00010000 || u32be(b, 4) === 0x00020000) && u32be(b, 8) >= 1 && u32be(b, 8) <= 10000) return hit('ttc', { how: `"ttcf" header, ${u32be(b, 8)} fonts` });
  if (A(0, 'wOFF') && u32be(b, 8) === n) return hit('woff', { how: '"wOFF" header, length field matches file' });
  if (A(0, 'wOF2') && u32be(b, 8) === n) return hit('woff2', { how: '"wOF2" header, length field matches file' });
  if ((A(0, 'wOFF') || A(0, 'wOF2')) && n >= 44) return hit(A(0, 'wOFF') ? 'woff' : 'woff2', { how: `"${ascii(b, 0, 4)}" header`, confidence: 'medium' });
  if (n >= 36 && u16(b, 34) === 0x504c && [0x00010000, 0x00020001, 0x00020002].includes(u32(b, 8)) && u32(b, 0) <= n + 4 && u32(b, 0) >= 36) return hit('eot', { how: `EOT magic 0x504C at offset 34, version ${hx(u32(b, 8))}` });
  if (b[0] === 0x80 && b[1] === 1 && A(6, '%!')) return hit('type1', { how: 'PFB segment header with "%!" text' });

  // --- serialization and data
  if (B(0, 'aced0005') && n >= 5 && b[4] >= 0x70 && b[4] <= 0x7e) return hit('java_ser', { how: `stream magic 0xACED, version 5, first type code ${hx(b[4], 2)}` });
  if (b[0] === 0x80 && b[1] >= 2 && b[1] <= 5 && n >= 4 && (b[n - 1] === 0x2e || (b[1] >= 4 && b[2] === 0x95))) return hit('pickle', { how: `PROTO opcode, protocol ${b[1]}${b[n - 1] === 0x2e ? ', STOP opcode at end' : ', FRAME opcode'}`, type: `Python pickle (protocol ${b[1]})` });
  if (B(0, '0001000000ffffffff01000000000000')) return hit('binaryformatter', { how: 'SerializationHeaderRecord (root 1, header -1, version 1.0)' });
  if (A(0, 'Obj\x01')) return hit('avro', { how: '"Obj\\x01" header' });
  if (A(0, 'PAR1') && n >= 12 && A(n - 4, 'PAR1')) return hit('parquet', { how: '"PAR1" at start and end' });
  if (A(0, 'ORC') && n >= 8 && A(n - 4, 'ORC')) return hit('orc', { how: '"ORC" header and postscript magic' });
  if (A(0, 'ARROW1') && n >= 12 && A(n - 6, 'ARROW1')) return hit('arrow', { how: '"ARROW1" at start and end' });
  if (A(0, 'FEA1') && A(n - 4, 'FEA1')) return hit('feather1', { how: '"FEA1" at start and end' });
  for (const off of [0, 512, 1024, 2048]) {
    if (off >= n) break;
    if (B(off, '894844460d0a1a0a')) {
      if (off === 512 && A(0, 'MATLAB 7.3 MAT-file')) return hit('mat', { how: '"MATLAB 7.3 MAT-file" text header, HDF5 signature at 0x200', type: 'MATLAB data file (v7.3, HDF5)' });
      return hit('hdf5', { how: `HDF5 signature at ${hx(off)}`, detail: off ? `user block of ${off} bytes` : '' });
    }
  }
  if (B(0, '0e031301')) return hit('hdf4', { how: 'HDF4 magic 0x0E031301' });
  if (A(0, 'CDF') && (b[3] === 1 || b[3] === 2 || b[3] === 5)) return hit('netcdf', { how: `"CDF" header, version byte ${b[3]}` });
  if (b[0] === 0x93 && A(1, 'NUMPY') && b[6] >= 1 && b[6] <= 3) return hit('npy', { how: `"\\x93NUMPY" header, version ${b[6]}.${b[7]}` });
  if (A(0, 'MATLAB 5.0 MAT-file') && n >= 128 && (A(126, 'IM') || A(126, 'MI'))) return hit('mat', { how: '"MATLAB 5.0 MAT-file" text header with endian indicator', type: 'MATLAB data file (Level 5)' });
  if (A(0, 'bplist0') || A(0, 'bplist1')) return hit('bplist', { how: `"${ascii(b, 0, 8)}" header` });
  if (b[0] === 0x64 && n >= 10) {
    const head = ascii(b, 0, Math.min(n, 64));
    if (/^d\d+:/.test(head) && (/^d8:announce/.test(head) || /^d13:announce-list/.test(head) || /^d\d+:[a-z ]+(\d+:|i\d+e|l|d)/.test(head) && indexOfAscii(b, '4:info', 0, Math.min(n, 1 << 20)) >= 0)) return hit('torrent', { how: 'bencoded dictionary with announce / info keys' });
  }
  if (n >= 16 && b[8] === 0x7b && u32(b, 4) === 0 && u32(b, 0) > 2 && u32(b, 0) + 8 <= n && b[8 + u32(b, 0) - 1] === 0x7d || (n >= 16 && b[8] === 0x7b && u32(b, 4) === 0 && u32(b, 0) + 8 <= n && b[8 + u32(b, 0) - 1] === 0x20 && b[9] === 0x22)) return hit('safetensors', { how: `8-byte header length ${u32(b, 0)} followed by a JSON header` });
  if (A(0, 'GGUF') && u32(b, 4) >= 1 && u32(b, 4) <= 3) return hit('gguf', { how: `"GGUF" header, version ${u32(b, 4)}` });
  if (A(0, 'TZif') && (b[4] === 0 || (b[4] >= 0x32 && b[4] <= 0x34))) return hit('tzif', { how: `"TZif" header, version ${b[4] ? String.fromCharCode(b[4]) : 1}` });
  if ((u16(b, 0) === 0x011a || u16(b, 0) === 0x021e) && n >= 12 && u16(b, 2) > 0 && u16(b, 2) < 4096 && b[12 + u16(b, 2) - 1] === 0) return hit('terminfo', { how: `terminfo magic ${hx(u16(b, 0), 4)}, name section ${u16(b, 2)} bytes`, detail: cstr(b, 12, 64) });
  if ((m0 === 0xde120495 || m0 === 0x950412de) && n >= 28 && (u32(b, 4) === 0 || u32(b, 4) === 1 || u32be(b, 4) === 0 || u32be(b, 4) === 1)) return hit('mo', { how: 'gettext magic 0x950412DE' });
  if (n >= 128 && A(36, 'acsp') && u32be(b, 0) <= n + 4 && u32be(b, 0) >= 128) return hit('icc', { how: '"acsp" signature at offset 36', detail: `${ascii(b, 12, 4).trim()} profile, colour space ${ascii(b, 16, 4).trim()}` });

  // --- tools, toolchains and app data
  if (A(0, 'BC\xc0\xde') || B(0, 'dec0170b')) return hit('llvm_bc', { how: B(0, 'dec0170b') ? 'bitcode wrapper magic 0x0B17C0DE' : '"BC\\xC0\\xDE" bitcode magic' });
  if (/^bvx[12n-]$/.test(ascii(b, 0, 4))) return hit('lzfse', { how: `"${ascii(b, 0, 4)}" block magic`, detail: { bvx1: 'uncompressed-header block', bvx2: 'compressed-header block', bvxn: 'LZVN block', 'bvx-': 'raw block' }[ascii(b, 0, 4)] });
  if (B(0, '040b') && (A(2, 'streamtyped') || A(2, 'typedstream'))) return hit('typedstream', { how: `"${ascii(b, 2, 11)}" header`, detail: A(2, 'streamtyped') ? 'little endian' : 'big endian' });
  if (A(0, 'GVariant') && n >= 24) return hit('gvariant', { how: '"GVariant" header' });
  if (B(0, 'ab4b5458203131bb0d0a1a0a') || B(0, 'ab4b5458203230bb0d0a1a0a')) return hit('ktx', { how: `"KTX ${ascii(b, 5, 2)}" identifier`, type: `Khronos KTX${b[5] === 0x32 ? '2' : ''} texture` });
  if (B(0, '59a66a95') && n >= 32 && u32be(b, 4) > 0 && u32be(b, 8) > 0 && [1, 8, 24, 32].includes(u32be(b, 12))) return hit('sunraster', { how: 'Sun raster magic 0x59A66A95', type: `Sun raster image (${u32be(b, 4)} x ${u32be(b, 8)}, ${u32be(b, 12)} bpp)` });
  if (u16be(b, 0) === 474 && n >= 512 && b[2] <= 1 && (b[3] === 1 || b[3] === 2) && u16be(b, 4) >= 1 && u16be(b, 4) <= 3) return hit('sgi', { how: 'SGI magic 474, storage and bytes-per-channel fields valid', type: `SGI image (${u16be(b, 6)} x ${u16be(b, 8)})` });
  if (A(0, 'BSJB') && u16(b, 4) === 1 && u16(b, 6) === 1 && n >= 20) return hit('portable_pdb', { how: `"BSJB" metadata root, version "${cstr(b, 16, Math.min(u32(b, 12), 32))}"`, detail: indexOfAscii(b, '#Pdb', 0, Math.min(n, 1024)) >= 0 ? 'portable PDB (debug symbols)' : 'standalone .NET metadata' });
  if (B(0, '3cb86418caef9c95cd211cbf60a1bddd')) return hit('qm', { how: 'Qt QM magic' });
  if (A(0, 'qres') && u32be(b, 4) >= 1 && u32be(b, 4) <= 3) return hit('qrc', { how: `"qres" header, version ${u32be(b, 4)}` });
  if (A(0, 'FasdUAS ')) return hit('scpt', { how: '"FasdUAS" header' });
  if (A(0, 'GOBJ\nMETADATA\r\n\x1a')) return hit('gir', { how: '"GOBJ METADATA" header' });
  if (A(0, 'glTF') && u32(b, 4) === 2 && u32(b, 8) <= n + 4) return hit('glb', { how: '"glTF" header, version 2' });
  if (A(0, 'Creative Voice File\x1a')) return hit('voc', { how: '"Creative Voice File" header' });
  if (A(0, 'Salted__') && n >= 16) return hit('openssl_enc', { how: '"Salted__" prefix followed by an 8-byte salt', detail: 'password-based encryption' });
  if (A(0, 'b0VIM ')) return hit('vim_swap', { how: '"b0VIM" header', detail: `editor ${cstr(b, 0, 12)}, file ${cstr(b, 108, 256)}` });
  if (u32be(b, 0) === 9994 && n >= 100 && u32(b, 28) === 1000) return hit('shapefile', { how: 'file code 9994, version 1000', detail: `shape type ${u32(b, 32)}` });
  if (A(0, '<stata_dta>')) return hit('stata', { how: '"<stata_dta>" header' });
  if (b[0] === 1 && A(1, 'gpg') && b[4] >= 2 && b[4] <= 4) return hit('gpg_trustdb', { how: `trust database record, version ${b[4]}` });
  if ((u32(b, 0) === 0xf11e041c || u32be(b, 0) === 0xf11e041c) && n >= 8) return hit('magic_mgc', { how: `magic number 0xF11E041C, version ${b[4]}` });
  if (B(0, '0000000020000000ffff0000ffff0000')) return hit('winres', { how: 'empty first resource entry (32-byte header) of a .res file' });
  if (A(0, 'MTLB') && n >= 32) return hit('metallib', { how: '"MTLB" header' });
  if (A(0, 'nut/multimedia container\0')) return hit('nut', { how: '"nut/multimedia container" identifier' });
  if (n >= 28 && (A(20, 'GIMP') || A(20, 'GPAT')) && u32be(b, 4) >= 1 && u32be(b, 4) <= 3) return hit('gimp_brush', { how: `"${ascii(b, 20, 4)}" magic at offset 20`, type: A(20, 'GPAT') ? 'GIMP pattern' : 'GIMP brush' });
  if (A(0, 'PXR-USDC')) return hit('usdc', { how: '"PXR-USDC" header' });
  if (b[0] === 0xf7 && b[1] === 2 && u32be(b, 2) === 25400000) return hit('dvi', { how: 'DVI preamble (id 2, num 25400000)' });
  if (B(0, 'b9faf10e') && u32(b, 4) >= 1 && u32(b, 4) <= 8) return hit('efi_fat', { how: `universal EFI magic 0x0EF1FAB9, ${u32(b, 4)} architectures` });
  if (b[0] === 0x55 && b[1] === 0xaa && n >= 0x40 && A(u16(b, 0x18), 'PCIR')) return hit('pci_rom', { how: `option ROM signature 0x55AA, "PCIR" structure at ${hx(u16(b, 0x18))}`, detail: `${b[2] * 512} bytes declared${u16(b, u16(b, 0x18) + 0x14) === 3 || b[u16(b, 0x18) + 0x14] === 3 ? ', EFI image' : ''}` });

  // --- disk images and filesystems (fixed deeper offsets)
  if (A(0, 'vhdxfile')) return hit('vhdx', { how: '"vhdxfile" identifier' });
  if (A(0, 'conectix')) return hit('vhd', { how: '"conectix" header copy at offset 0' });
  if ((A(0, 'KDMV') || A(0, 'COWD')) && u32(b, 4) >= 1 && u32(b, 4) <= 3) return hit('vmdk', { how: `"${ascii(b, 0, 4)}" sparse extent header, version ${u32(b, 4)}` });
  if (B(0, '514649fb') && u32be(b, 4) >= 1 && u32be(b, 4) <= 3) return hit('qcow', { how: `"QFI\\xFB" header, version ${u32be(b, 4)}`, type: `QEMU copy-on-write disk (QCOW${u32be(b, 4) === 1 ? '' : u32be(b, 4)})` });
  if (n >= 0x48 && u32(b, 0x40) === 0xbeda107f) return hit('vdi', { how: 'VDI signature 0xBEDA107F at 0x40', detail: cstr(b, 0, 64).trim() });
  if (A(0, 'WithoutFreeSpace') || A(0, 'WithouFreSpacExt')) return hit('parallels_hdd', { how: `"${ascii(b, 0, 16)}" header` });
  if (A(0, 'MSWIM\0\0\0')) return hit('wim', { how: '"MSWIM" header' });
  if (A(0, 'encrcdsa') || A(0, 'cdsaencr')) return hit('dmg_encrypted', { how: `"${ascii(b, 0, 8)}" header` });
  if (A(0, 'sprs') && u32be(b, 4) === 3) return hit('sparseimage', { how: '"sprs" header, version 3' });
  if (A(0, 'hsqs') && u16(b, 28) >= 2 && u16(b, 28) <= 4) return hit('squashfs', { how: `"hsqs" superblock, version ${u16(b, 28)}.${u16(b, 30)}`, detail: u16(b, 28) === 4 ? `${{ 1: 'gzip', 2: 'LZMA', 3: 'LZO', 4: 'XZ', 5: 'LZ4', 6: 'Zstandard' }[u16(b, 20)] || 'unknown'} compression, ${u32(b, 4)} inodes` : '', end: u16(b, 28) === 4 ? u64(b, 40) : 0 });
  if (A(0, 'sqsh') && u16be(b, 28) >= 2 && u16be(b, 28) <= 4) return hit('squashfs', { how: `"sqsh" big-endian superblock, version ${u16be(b, 28)}` });
  if (B(0, '453dcd28') && A(16, 'Compressed ROMFS')) return hit('cramfs', { how: 'cramfs magic and "Compressed ROMFS" signature', end: u32(b, 4) });
  if (A(0, '-rom1fs-')) return hit('romfs', { how: '"-rom1fs-" header', end: u32be(b, 8) });
  if (B(0, '8519') && n >= 12 && [0xe001, 0xe002, 0x2003, 0x2004, 0x2006, 0xe008, 0xe009, 0xa00a].includes(u16(b, 2))) return hit('jffs2', { how: `JFFS2 node magic 0x1985, node type ${hx(u16(b, 2), 4)}`, confidence: 'medium' });
  if (A(0, 'UBI#') && b[4] === 1) return hit('ubi', { how: '"UBI#" erase counter header, version 1' });
  if (B(0, '31181006') && n >= 24 && b[20] === 6) return hit('ubifs', { how: 'UBIFS node magic, superblock node' });
  if (m0 === 0x27051956 && n >= 64) {
    const hdr = b.slice(0, 64);
    const want = u32be(hdr, 4);
    hdr[4] = hdr[5] = hdr[6] = hdr[7] = 0;
    if (crc32(hdr) === want) {
      const os = { 5: 'Linux', 17: 'U-Boot', 20: 'OpenRTOS', 22: 'QNX' }[b[28]] || `OS ${b[28]}`;
      const arch = { 2: 'ARM', 3: 'x86', 5: 'MIPS', 7: 'PowerPC', 22: 'AArch64', 26: 'RISC-V' }[b[29]] || `arch ${b[29]}`;
      const typ = { 1: 'standalone', 2: 'kernel', 3: 'RAM disk', 4: 'multi-file', 5: 'firmware', 6: 'script', 7: 'filesystem', 8: 'flat device tree' }[b[30]] || `type ${b[30]}`;
      return hit('uimage', { how: 'uImage magic 0x27051956, header CRC verified', detail: `"${cstr(b, 32, 32)}", ${os} ${arch} ${typ}, ${{ 0: 'uncompressed', 1: 'gzip', 2: 'bzip2', 3: 'LZMA', 4: 'LZO', 5: 'LZ4', 6: 'Zstandard' }[b[31]] || 'compressed'}`, end: 64 + u32be(b, 12) });
    }
  }
  if (A(0, 'ANDROID!')) return hit('android_boot', { how: '"ANDROID!" header', detail: `header version ${u32(b, 40)}` });
  if (A(0, 'VNDRBOOT')) return hit('android_vendor_boot', { how: '"VNDRBOOT" header' });
  if (B(0, '3aff26ed') && u16(b, 4) === 1 && u16(b, 8) === 28 && u16(b, 10) === 12) return hit('android_sparse', { how: 'sparse magic 0xED26FF3A, version 1, header sizes 28/12', detail: `${u32(b, 16)} blocks of ${u32(b, 12)} bytes` });
  if (A(0, 'XFSB') && [512, 1024, 2048, 4096, 8192, 16384, 32768, 65536].includes(u32be(b, 4))) return hit('xfs', { how: '"XFSB" superblock', detail: `block size ${u32be(b, 4)}` });
  if (n >= 32 + 4 && A(32, 'NXSB')) return hit('apfs', { how: '"NXSB" container superblock at offset 32', detail: `block size ${u32(b, 36)}` });
  if (n >= 1024 + 4 && ((A(1024, 'H+') && u16be(b, 1026) === 4) || (A(1024, 'HX') && u16be(b, 1026) === 5))) return hit('hfsplus', { how: `"${ascii(b, 1024, 2)}" volume header at 0x400, version ${u16be(b, 1026)}`, type: A(1024, 'HX') ? 'HFSX filesystem image' : 'HFS+ filesystem image' });
  if (n >= 1084 && u16(b, 1080) === 0xef53 && u32(b, 1024 + 76) <= 1 && u32(b, 1024 + 24) <= 6) {
    const compat = u32(b, 1024 + 0x5c);
    const incompat = u32(b, 1024 + 0x60);
    const ver = incompat & 0x2c0 ? 'ext4' : compat & 4 ? 'ext3' : 'ext2';
    const label = cstr(b, 1024 + 0x78, 16);
    return hit('ext', { how: `superblock magic 0xEF53 at 0x438, features compat ${hx(compat)} incompat ${hx(incompat)}`, type: `${ver} filesystem image`, detail: label ? `label "${label}"` : '' });
  }
  if (n >= 0x10048 && A(0x10040, '_BHRfS_M')) return hit('btrfs', { how: '"_BHRfS_M" superblock at 0x10040' });
  for (const off of [0x8001, 0x8801, 0x9001]) {
    if (n < off + 5) break;
    if (A(off, 'CD001')) {
      const pvd = 0x8000;
      const blocks = u32(b, pvd + 80);
      const bs = u16(b, pvd + 128) || 2048;
      const udf = indexOfAscii(b, 'NSR0', 0x8000, Math.min(n, 0x10000)) >= 0;
      const label = ascii(b, pvd + 40, 32).trim();
      return hit(udf ? 'udf' : 'iso', { how: `"CD001" volume descriptor at ${hx(off)}${udf ? ', UDF "NSR0" descriptor too' : ''}`, type: udf ? 'ISO 9660 / UDF bridge disc image' : 'ISO 9660 disc image', detail: label ? `volume "${label}"` : '', end: A(0x8001, 'CD001') && b[0x8000] === 1 ? blocks * bs : 0 });
    }
    if (A(off, 'BEA01') && indexOfAscii(b, 'NSR0', off, Math.min(n, 0x10000)) >= 0) return hit('udf', { how: `"BEA01" and "NSR0" volume structure descriptors from ${hx(off)}` });
  }
  if (n >= 512 && b[510] === 0x55 && b[511] === 0xaa) {
    const r = classifyBootSector(b);
    if (r) return r;
  }

  // --- tail-defined formats
  if (n >= 1024 && A(n - 18, 'TRUEVISION-XFILE.\0') && [1, 2, 3, 9, 10, 11, 32, 33].includes(b[2])) return hit('tga', { how: 'TGA 2.0 footer "TRUEVISION-XFILE"', type: `Targa image (${u16(b, 12)} x ${u16(b, 14)})` });
  if (deep && n >= 18) {
    const tg = classifyTga(b);
    if (tg) return tg;
  }
  if (n >= 48 && B(n - 8, '57fb808b247547db')) return hit('leveldb_table', { how: 'table footer magic 0xDB4775248B80FB57' });
  if (n >= 48 && B(n - 8, 'f7cff485b741e288')) return hit('rocksdb_table', { how: 'block-based table footer magic 0x88E241B785F4CFF7' });
  if (deep && n >= 64) {
    const mm = indexOfBytes(b, bytesOf('abcdef4d61784d696e642e636f6d'), Math.max(0, n - 131072));
    if (mm >= 0) return hit('mmdb', { how: `metadata marker "\\xAB\\xCD\\xEFMaxMind.com" at ${hx(mm)}` });
  }
  if (n >= 64 && pgpPacket(b)) {
    const p = pgpPacket(b);
    if (p && (p.len >= 0 || p.tag === 8 || p.tag === 11 || p.tag === 18)) return hit('pgp_binary', { how: `OpenPGP packet tag ${p.tag} (${p.kind}), ${p.len >= 0 ? `length ${p.len}` : 'partial length'}`, type: `OpenPGP ${p.kind}`, confidence: p.tag === 6 || p.tag === 5 || p.tag === 2 || p.tag === 1 ? 'high' : 'medium' });
  }
  if (b[0] === 0x30) {
    const r = classifyDer(b);
    if (r) return r;
  }
  if (u32(b, 0) === 40 && n >= 40 && u16(b, 12) === 1 && [1, 4, 8, 16, 24, 32].includes(u16(b, 14)) && u32(b, 16) <= 6 && u32(b, 4) > 0 && u32(b, 4) < 65536 && (u32(b, 8) | 0) !== 0 && Math.abs(u32(b, 8) | 0) < 65536) return hit('dib', { how: 'BITMAPINFOHEADER (size 40, 1 plane, valid bit depth)', confidence: 'medium', type: `Device-independent bitmap (${u32(b, 4)} x ${Math.abs(u32(b, 8) | 0)}, ${u16(b, 14)} bpp)` });
  if (n >= 60 && deep) {
    const c = classifyCoff(b);
    if (c) return c;
  }
  return null;
}

// ---------------------------------------------------------------------------
// Per-format classifiers referenced by detect()
// ---------------------------------------------------------------------------
function innerOf(out) {
  if (!out || out.length < 4) return null;
  if (out.length >= 512 && tarChecksumOk(out, 0)) return { ...hit('tar'), how: 'decompressed prefix starts with a valid TAR header (checksum verified)' };
  return detect(out, false) || (looksLikeText(out) ? classifyText(looksLikeText(out), '') : null);
}

function classifyGzip(b, deep) {
  const flags = b[3];
  let p = 10;
  if (flags & 4) p += 2 + u16(b, p);
  let name = '';
  if (flags & 8) { name = cstr(b, p, 1024); p += name.length + 1; }
  let comment = '';
  if (flags & 16) { comment = cstr(b, p, 256); p += comment.length + 1; }
  const mtime = u32(b, 4);
  const os = { 0: 'FAT', 3: 'Unix', 7: 'Macintosh', 10: 'TOPS-20', 11: 'NTFS', 255: 'unknown' }[b[9]] || `OS ${b[9]}`;
  const out = deep ? inflatePrefix('gzip', b) : null;
  const inner = deep ? innerOf(out) : null;
  const detail = [];
  if (name) detail.push(`original name "${name}"`);
  if (comment) detail.push(`comment "${comment}"`);
  if (mtime) detail.push(`modified ${new Date(mtime * 1000).toISOString().replace('.000Z', 'Z')}`);
  detail.push(`created on ${os}`);
  const isTar = inner && inner.id === 'tar';
  const type = isTar ? 'gzip-compressed TAR archive' : inner ? `gzip-compressed ${inner.type}` : 'gzip compressed data';
  return hit('gzip', {
    how: `gzip header 1F8B, deflate method, flags ${hx(flags, 2)}${inner ? `; ${inner.how ? 'inflated prefix: ' + inner.how : ''}` : ''}`,
    type, detail: detail.join('; '), originalName: name || undefined, inner: inner ? inner.type : undefined, innerId: inner ? inner.id : undefined,
    extensions: isTar ? ['tgz', 'gz', 'taz'] : TYPES.gzip.extensions,
  });
}

function classifyZstd(b, deep) {
  const out = deep ? inflatePrefix('zstd', b) : null;
  const inner = deep ? innerOf(out) : null;
  const isTar = inner && inner.id === 'tar';
  return hit('zstd', {
    how: `Zstandard frame magic 0xFD2FB528${inner ? `; decompressed prefix: ${inner.how}` : ''}`,
    type: isTar ? 'Zstandard-compressed TAR archive' : inner ? `Zstandard-compressed ${inner.type}` : 'Zstandard compressed data',
    inner: inner ? inner.type : undefined, innerId: inner ? inner.id : undefined,
    extensions: isTar ? ['tzst', 'zst'] : TYPES.zstd.extensions,
  });
}

const PDF_KEYS = ['JavaScript', 'JS', 'OpenAction', 'AA', 'Launch', 'EmbeddedFile', 'Encrypt', 'ObjStm', 'AcroForm', 'XFA', 'RichMedia', 'URI', 'SubmitForm', 'GoToR', 'GoToE'];
function pdfKeywords(b, from = 0) {
  const counts = {};
  let i = from;
  const n = b.length;
  while (i < n) {
    i = b.indexOf(0x2f, i);
    if (i < 0) break;
    i++;
    const c = b[i];
    if (!(c >= 0x41 && c <= 0x5a)) continue;
    for (const k of PDF_KEYS) {
      if (b[i] !== k.charCodeAt(0)) continue;
      let j = 1;
      while (j < k.length && b[i + j] === k.charCodeAt(j)) j++;
      if (j < k.length) continue;
      const nx = b[i + k.length];
      if ((nx >= 0x41 && nx <= 0x5a) || (nx >= 0x61 && nx <= 0x7a) || (nx >= 0x30 && nx <= 0x39)) continue;
      counts[k] = (counts[k] || 0) + 1;
    }
  }
  return counts;
}

function classifyPdf(b, off, deep) {
  const version = ascii(b, off + 5, 3);
  const res = hit('pdf', { how: off ? `"%PDF-${version}" header at ${hx(off)} (allowed within the first 1024 bytes)` : `"%PDF-${version}" header`, type: `PDF document (version ${version})` });
  if (!deep) return res;
  const k = pdfKeywords(b, off);
  res.pdfKeywords = k;
  const notes = [];
  if (k.JavaScript || k.JS) notes.push('JavaScript');
  if (k.OpenAction || k.AA) notes.push('automatic actions');
  if (k.Launch) notes.push('Launch action');
  if (k.EmbeddedFile) notes.push('embedded files');
  if (k.XFA) notes.push('XFA form');
  if (k.RichMedia) notes.push('rich media');
  if (k.SubmitForm || k.GoToR || k.GoToE) notes.push('remote actions');
  const d = [];
  if (off) d.push(`${off} bytes precede the PDF header`);
  if (notes.length) d.push(`contains ${notes.join(', ')}`);
  if (k.Encrypt) d.push('encrypted');
  if (k.ObjStm) d.push('uses object streams (keywords may be hidden in compressed streams)');
  res.detail = d.join('; ');
  const eof = lastIndexOfAscii(b, '%%EOF');
  if (eof >= 0) {
    let e = eof + 5;
    while (e < b.length && (b[e] === 0x0d || b[e] === 0x0a || b[e] === 0x20 || b[e] === 0x00)) e++;
    res.end = e;
  }
  return res;
}

function walkPng(b) {
  let p = 8;
  const out = { end: 0, apng: false, width: 0, height: 0, chunks: '', warnings: [] };
  if (!hasAscii(b, 'IHDR', 12)) return out;
  out.width = u32be(b, 16);
  out.height = u32be(b, 20);
  let idat = false;
  let count = 0;
  let text = 0;
  while (p + 12 <= b.length) {
    const len = u32be(b, p);
    const type = ascii(b, p + 4, 4);
    if (!/^[A-Za-z]{4}$/.test(type) || len > 0x7fffffff) { out.warnings.push(`invalid chunk at ${hx(p)}`); break; }
    const next = p + 12 + len;
    count++;
    if (type === 'IDAT') idat = true;
    if (type === 'acTL' && !idat) out.apng = true;
    if (type === 'tEXt' || type === 'zTXt' || type === 'iTXt') text++;
    if (next > b.length) { out.warnings.push(`chunk ${type} at ${hx(p)} runs past the end of the file`); break; }
    if (type === 'IEND') { out.end = next; break; }
    p = next;
  }
  out.chunks = `${count} chunks${text ? `, ${text} text chunk${text > 1 ? 's' : ''}` : ''}`;
  return out;
}

function walkJpeg(b) {
  const n = b.length;
  let p = 2;
  let kind = '';
  let guard = 0;
  while (p + 4 <= n && guard++ < 1e6) {
    if (b[p] !== 0xff) return { end: 0, kind };
    const mk = b[p + 1];
    if (mk === 0xff) { p++; continue; }
    if (mk === 0xd9) return { end: p + 2, kind };
    if ((mk >= 0xd0 && mk <= 0xd7) || mk === 0x01 || mk === 0xd8) { p += 2; continue; }
    const len = u16be(b, p + 2);
    if (len < 2) return { end: 0, kind };
    if (mk === 0xe0 && hasAscii(b, 'JFIF', p + 4)) kind = kind || 'JFIF';
    if (mk === 0xe1 && hasAscii(b, 'Exif', p + 4)) kind = kind ? `${kind}, Exif` : 'Exif';
    p += 2 + len;
    if (mk === 0xda) {
      // entropy-coded data: next marker is 0xFF followed by a byte other than 0x00 / RSTn / 0xFF
      let q = p;
      for (;;) {
        q = b.indexOf(0xff, q);
        if (q < 0 || q + 1 >= n) return { end: 0, kind };
        const c = b[q + 1];
        if (c === 0x00 || (c >= 0xd0 && c <= 0xd7) || c === 0xff) { q++; continue; }
        break;
      }
      p = q;
    }
  }
  return { end: 0, kind };
}

function walkGif(b) {
  const n = b.length;
  let p = 13;
  if (b[10] & 0x80) p += 3 * 2 ** ((b[10] & 7) + 1);
  let frames = 0;
  const skipSub = () => {
    while (p < n) {
      const s = b[p];
      p += 1;
      if (s === 0) return true;
      p += s;
    }
    return false;
  };
  while (p < n) {
    const c = b[p];
    if (c === 0x3b) return { end: p + 1, frames };
    if (c === 0x21) { p += 2; if (!skipSub()) break; }
    else if (c === 0x2c) {
      frames++;
      const lf = b[p + 9];
      p += 10;
      if (lf & 0x80) p += 3 * 2 ** ((lf & 7) + 1);
      p++;
      if (!skipSub()) break;
    } else break;
  }
  return { end: 0, frames };
}

function classifyIco(b) {
  const type = u16(b, 2);
  const count = u16(b, 4);
  if (u16(b, 0) !== 0 || (type !== 1 && type !== 2) || count < 1 || count > 512) return null;
  const n = b.length;
  let end = 6 + 16 * count;
  for (let i = 0; i < count; i++) {
    const e = 6 + 16 * i;
    if (e + 16 > n) return null;
    if (b[e + 3] !== 0 && b[e + 3] !== 255) return null;
    const size = u32(b, e + 8);
    const off = u32(b, e + 12);
    if (!size || off < 6 + 16 * count || off >= n) return null;
    if (type === 1 && (u16(b, e + 4) > 1 || ![0, 1, 2, 4, 8, 16, 24, 32].includes(u16(b, e + 6)))) return null;
    end = Math.max(end, off + size);
  }
  const first = u32(b, 18);
  if (!(startsWith(b, bytesOf('89504e47'), first) || [12, 40, 52, 56, 108, 124].includes(u32(b, first)))) return null;
  return hit(type === 1 ? 'ico' : 'cur', { how: `${type === 1 ? 'icon' : 'cursor'} directory with ${count} entr${count > 1 ? 'ies' : 'y'}, first image is ${startsWith(b, bytesOf('89504e47'), first) ? 'PNG' : 'a DIB'}`, type: `${type === 1 ? 'Windows icon (ICO)' : 'Windows cursor (CUR)'}, ${count} image${count > 1 ? 's' : ''}`, end: end <= n ? end : 0 });
}

function classifyIsoBmff(b) {
  const size = u32be(b, 0);
  const major = ascii(b, 8, 4);
  const brands = new Set([major]);
  for (let o = 16; o + 4 <= Math.min(size, b.length, 256); o += 4) brands.add(ascii(b, o, 4));
  const has = (...xs) => xs.some((x) => brands.has(x));
  // top-level box walk for the end of the file
  let p = 0;
  let boxes = 0;
  let end = 0;
  while (p + 8 <= b.length && boxes < 100000) {
    let s = u32be(b, p);
    const t = ascii(b, p + 4, 4);
    if (!/^[\x20-\x7e]{4}$/.test(t)) { end = boxes >= 2 ? p : 0; break; }
    if (s === 1) s = u64be(b, p + 8);
    else if (s === 0) s = b.length - p;
    if (s < 8) { end = 0; break; }
    p += s;
    boxes++;
    if (p === b.length) { end = p; break; }
  }
  const how = `"ftyp" box, major brand "${major.trim()}"${brands.size > 1 ? `, compatible ${[...brands].filter((x) => x !== major).map((x) => x.trim()).join(' ')}` : ''}`;
  const R = (id, extra = {}) => hit(id, { how, end, ...extra });
  if (has('avif', 'avis')) return R('avif');
  if (has('heic', 'heix', 'hevc', 'hevx', 'heim', 'heis', 'hevm', 'hevs', 'mif1', 'msf1', 'mif2')) return R('heif');
  if (major === 'crx ') return R('cr3');
  if (major === 'jxl ') return R('jxl');
  if (major === 'jp2 ' || major === 'jpx ' || major === 'mjp2') return R('jp2');
  if (/^M4[ABP] $/.test(major)) return R('m4a', { type: major === 'M4B ' ? 'MPEG-4 audio book' : 'MPEG-4 audio' });
  if (major === 'qt  ') return R('mov');
  if (/^3g[p2egs]/.test(major)) return R('3gp', { type: major.startsWith('3g2') ? '3GPP2 multimedia' : '3GPP multimedia' });
  if (/^M4V/.test(major)) return R('mp4', { type: 'MPEG-4 video (M4V)' });
  if (has('isom', 'iso2', 'iso3', 'iso4', 'iso5', 'iso6', 'iso7', 'iso8', 'iso9', 'mp41', 'mp42', 'mp71', 'avc1', 'dash', 'msnv', 'MSNV', 'mmp4', 'f4v ', 'F4V ', 'NDAS', 'XAVC', 'mp4v', 'cmfc', 'cmf2', 'hvc1')) return R('mp4');
  return R('isobmff', { type: `ISO base media file (brand ${major.trim()})`, confidence: 'medium' });
}

const MBR_TYPES = { 0x01: 'FAT12', 0x04: 'FAT16', 0x05: 'extended', 0x06: 'FAT16', 0x07: 'NTFS / exFAT', 0x0b: 'FAT32', 0x0c: 'FAT32 (LBA)', 0x0e: 'FAT16 (LBA)', 0x0f: 'extended (LBA)', 0x27: 'recovery', 0x82: 'Linux swap', 0x83: 'Linux', 0x8e: 'Linux LVM', 0xa5: 'FreeBSD', 0xa6: 'OpenBSD', 0xa8: 'Apple UFS', 0xaf: 'Apple HFS+ / APFS', 0xee: 'GPT protective', 0xef: 'EFI system', 0xfd: 'Linux RAID' };
function classifyBootSector(b) {
  const A = (o, s) => hasAscii(b, s, o);
  const how0 = 'boot signature 0x55AA at 0x1FE';
  const bps = u16(b, 11);
  if (A(3, 'NTFS    ')) return hit('ntfs', { how: `${how0}, OEM id "NTFS"`, detail: `${bps} bytes per sector` });
  if (A(3, 'EXFAT   ')) return hit('exfat', { how: `${how0}, OEM id "EXFAT"` });
  if (A(3, '-FVE-FS-')) return hit('bitlocker', { how: `${how0}, OEM id "-FVE-FS-"` });
  if ([512, 1024, 2048, 4096].includes(bps) && (A(54, 'FAT12   ') || A(54, 'FAT16   ') || A(54, 'FAT     ') || A(82, 'FAT32   '))) {
    const kind = A(82, 'FAT32   ') ? 'FAT32' : ascii(b, 54, 5).trim();
    const label = (A(82, 'FAT32   ') ? ascii(b, 71, 11) : ascii(b, 43, 11)).trim();
    return hit('fat', { how: `${how0}, "${kind}" filesystem type string, ${bps} bytes per sector`, type: `${kind} filesystem image`, detail: label && label !== 'NO NAME' ? `label "${label}"` : '' });
  }
  if (b.length >= 520 && A(512, 'EFI PART')) return hit('gpt', { how: `${how0}, "EFI PART" header at 0x200` });
  if (b.length >= 0x206 && A(0x202, 'HdrS')) return hit('linux_kernel_x86', { how: `${how0}, boot protocol "HdrS" at 0x202` });
  const parts = [];
  let okTable = true;
  for (let i = 0; i < 4; i++) {
    const e = 446 + i * 16;
    const st = b[e];
    const typ = b[e + 4];
    if (st !== 0 && st !== 0x80) { okTable = false; break; }
    if (typ) parts.push(`${hx(typ, 2)} ${MBR_TYPES[typ] || 'unknown'}${st === 0x80 ? ' (active)' : ''}`);
  }
  if (okTable && parts.length) return hit('mbr', { how: `${how0}, partition table with ${parts.length} entr${parts.length > 1 ? 'ies' : 'y'}`, detail: `partitions: ${parts.join(', ')}` });
  if (b[0] === 0xeb || b[0] === 0xe9 || b[0] === 0xfa || b[0] === 0x33) return hit('mbr', { how: `${how0}, x86 code at offset 0, no valid partition table`, type: 'Boot sector (no partition table)', confidence: 'medium' });
  return null;
}

// Targa without the 2.0 footer: header fields must be consistent and the
// pixel data (raw or RLE packets) must exactly cover width x height.
function classifyTga(b) {
  const n = b.length;
  const idLen = b[0];
  const cmType = b[1];
  const type = b[2];
  const cmLen = u16(b, 5);
  const cmDepth = b[7];
  const w = u16(b, 12);
  const h = u16(b, 14);
  const depth = b[16];
  const desc = b[17];
  if (cmType > 1 || ![1, 2, 3, 9, 10, 11].includes(type) || !w || !h || ![8, 15, 16, 24, 32].includes(depth) || (desc & 0xc0)) return null;
  if (cmType === 0 && (cmLen || cmDepth || u16(b, 3))) return null;
  if (cmType === 1 && (type !== 1 && type !== 9 || ![15, 16, 24, 32].includes(cmDepth))) return null;
  if ((type === 1 || type === 9) && cmType !== 1) return null;
  const bpp = (depth + 7) >> 3;
  let p = 18 + idLen + (cmType ? cmLen * ((cmDepth + 7) >> 3) : 0);
  const pixels = w * h;
  if (type < 9) {
    p += pixels * bpp;
  } else {
    let got = 0;
    while (got < pixels && p < n) {
      const hd = b[p++];
      const cnt = (hd & 0x7f) + 1;
      p += hd & 0x80 ? bpp : cnt * bpp;
      got += cnt;
    }
    if (got !== pixels) return null;
  }
  const rest = n - p;
  if (rest < 0 || (rest > 0 && rest !== 26 && !(rest > 26 && hasAscii(b, 'TRUEVISION-XFILE.', n - 18)) && !isAllZero(b, p, n))) return null;
  return hit('tga', { how: `Targa header (type ${type}, ${depth} bpp) and ${type >= 9 ? 'RLE packets' : 'pixel data'} cover exactly ${w} x ${h} pixels`, type: `Targa image (${w} x ${h}, ${depth} bpp${type >= 9 ? ', RLE' : ''})`, confidence: 'medium', end: p });
}

const COFF_MACHINES = new Set([0x14c, 0x8664, 0x1c0, 0x1c4, 0xaa64, 0xa641, 0x200, 0x1c2, 0xebc]);
function classifyCoff(b) {
  const n = b.length;
  if (u16(b, 0) === 0 && u16(b, 2) === 0xffff) {
    if (u16(b, 4) === 2 && startsWith(b, bytesOf('c7a1bad1eebaa94baf20faf66aa4dcb8'), 12)) return hit('coff', { how: 'big object header (ANON_OBJECT_HEADER_BIGOBJ)', type: `COFF big object file (${PE_MACHINES[u16(b, 6)] || hx(u16(b, 6), 4)})` });
    if (u16(b, 4) === 0 && PE_MACHINES[u16(b, 6)]) return hit('coff', { how: 'short import object header (sig1 0, sig2 0xFFFF, version 0)', type: `COFF import object (${PE_MACHINES[u16(b, 6)]})`, detail: `${cstr(b, 20, 128)} from ${cstr(b, 20 + cstr(b, 20, 128).length + 1, 128)}` });
  }
  const machine = u16(b, 0);
  const nsec = u16(b, 2);
  const symPtr = u32(b, 8);
  const nsyms = u32(b, 12);
  if (!COFF_MACHINES.has(machine) || nsec < 1 || nsec > 65279 || u16(b, 16) !== 0 || (u16(b, 18) & 0x2002)) return null;
  if (symPtr && symPtr + nsyms * 18 > n) return null;
  if (20 + nsec * 40 > n) return null;
  for (let i = 0; i < nsec; i++) {
    const s = 20 + i * 40;
    const name = cstr(b, s, 8);
    if (!/^[./$A-Za-z_][\x21-\x7e]*$/.test(name)) return null;
    const rawSize = u32(b, s + 16);
    const rawPtr = u32(b, s + 20);
    if (rawSize && rawPtr && (rawPtr < 20 + nsec * 40 || rawPtr + rawSize > n)) return null;
  }
  return hit('coff', { how: `COFF file header: machine ${hx(machine, 4)}, ${nsec} sections, no optional header, symbol table at ${hx(symPtr)}`, type: `COFF object file (${PE_MACHINES[machine]})`, detail: `first section ${cstr(b, 20, 8)}` });
}

// ---------------------------------------------------------------------------
// Text: encoding detection and content classification
// ---------------------------------------------------------------------------
const TEXT_SAMPLE = 65536;
function looksLikeText(input) {
  let b = input;
  // trailing NUL padding after text (fixed-size records, pre-allocated files)
  if (b.length <= TEXT_SAMPLE && b.length && b[b.length - 1] === 0) {
    let e = b.length;
    while (e > 0 && b[e - 1] === 0) e--;
    if (e > 0 && b[0] !== 0xff && b[0] !== 0xfe && !(b.length > 1 && b[1] === 0)) b = b.subarray(0, e);
  }
  const n = Math.min(b.length, TEXT_SAMPLE);
  if (!n) return null;
  const whole = n === b.length;
  const dec = (label, from = 0) => { try { return new TextDecoder(label).decode(b.subarray(from, n), { stream: !whole }); } catch { return null; } };
  if (startsWith(b, [0xff, 0xfe, 0, 0])) return { encoding: 'UTF-32LE', text: utf32(b, n, true), whole };
  if (startsWith(b, [0, 0, 0xfe, 0xff])) return { encoding: 'UTF-32BE', text: utf32(b, n, false), whole };
  if (startsWith(b, [0xff, 0xfe]) || startsWith(b, [0xfe, 0xff])) {
    const le = b[0] === 0xff;
    const text = dec(le ? 'utf-16le' : 'utf-16be', 2);
    if (text === null) return null;
    return ctlRatioOk(text) ? { encoding: le ? 'UTF-16LE' : 'UTF-16BE', text, whole } : null;
  }
  // UTF-16 without BOM: ASCII text with every other byte zero
  if (n >= 16) {
    const lim = Math.min(n, 4096) & ~1;
    let zOdd = 0;
    let zEven = 0;
    let pOdd = 0;
    let pEven = 0;
    const pr = (c) => (c >= 0x20 && c < 0x7f) || c === 9 || c === 10 || c === 13;
    for (let i = 0; i < lim; i += 2) {
      if (b[i + 1] === 0) { zOdd++; if (pr(b[i])) pEven++; }
      if (b[i] === 0) { zEven++; if (pr(b[i + 1])) pOdd++; }
    }
    if (zOdd > (lim / 2) * 0.9 && zEven < lim / 20 && pEven > zOdd * 0.9) {
      const text = dec('utf-16le');
      if (text && ctlRatioOk(text) && proseLike(text)) return { encoding: 'UTF-16LE (no BOM)', text, whole };
    }
    if (zEven > (lim / 2) * 0.9 && zOdd < lim / 20 && pOdd > zEven * 0.9) {
      const text = dec('utf-16be');
      if (text && ctlRatioOk(text) && proseLike(text)) return { encoding: 'UTF-16BE (no BOM)', text, whole };
    }
  }
  // Hard control bytes (0x01-0x07, 0x0E-0x1A, 0x1C-0x1E) never occur in text,
  // except a DOS end-of-file 0x1A as the very last byte. Backspace (man page
  // overstrike) and 0x1F (Info node separator) are tolerated in small numbers.
  let soft = 0;
  let high = 0;
  for (let i = 0; i < n; i++) {
    const c = b[i];
    if (c >= 0x20 && c < 0x80) continue;
    if (c >= 0x80) { high++; continue; }
    if (c === 9 || c === 10 || c === 13 || c === 12 || c === 11 || c === 27) continue;
    if (c === 8 || c === 0x1f) { soft++; continue; }
    if (c === 0x1a && i === b.length - 1) continue;
    return null;
  }
  const control = soft;
  if (soft / n > 0.01) return null;
  try {
    const text = new TextDecoder('utf-8', { fatal: true }).decode(b.subarray(0, n), { stream: !whole });
    const bom = startsWith(b, [0xef, 0xbb, 0xbf]);
    return { encoding: bom ? 'UTF-8 with BOM' : high ? 'UTF-8' : 'ASCII', text: text.replace(/^\ufeff/, ''), whole };
  } catch {
    // Legacy single-byte text: mostly printable ASCII with some high bytes
    if (control) return null;
    let s = '';
    for (let i = 0; i < n; i++) s += String.fromCharCode(b[i]);
    return { encoding: 'single-byte (Latin-1 / Windows-125x)', text: s, whole };
  }
}
function utf32(b, n, le) {
  let s = '';
  for (let i = 4; i + 4 <= n; i += 4) {
    const cp = le ? u32(b, i) : u32be(b, i);
    if (cp > 0x10ffff) return '';
    s += String.fromCodePoint(cp);
  }
  return s;
}
function proseLike(text) {
  const t = text.slice(0, 4096);
  if (!t.length) return false;
  const ws = (t.match(/\s/g) || []).length;
  const al = (t.match(/[A-Za-z0-9]/g) || []).length;
  return ws / t.length >= 0.03 && al / t.length >= 0.4;
}
function ctlRatioOk(text) {
  let c = 0;
  const lim = Math.min(text.length, 8192);
  for (let i = 0; i < lim; i++) {
    const x = text.charCodeAt(i);
    if (x === 0 || (x < 9) || (x > 13 && x < 32 && x !== 27) || x === 0xfffd) c++;
  }
  return lim > 0 && c / lim < 0.02;
}

// scored source-language patterns: [regex, weight] (global regexes count hits, capped)
const LANG_RULES = {
  powershell: [[/\b(Invoke-Expression|Invoke-WebRequest|Invoke-RestMethod|Invoke-Command|Start-Process|Set-ExecutionPolicy|Get-ChildItem|Get-Content|Set-Content|Out-File|Write-Host|Write-Output|New-Object|Add-Type|Get-WmiObject|Get-CimInstance|ConvertTo-SecureString|ConvertFrom-Json|ConvertTo-Json|Import-Module|Export-ModuleMember|Test-Path|Remove-Item|Copy-Item|Join-Path|Split-Path|Select-Object|Where-Object|ForEach-Object|Get-ItemProperty|Set-ItemProperty|New-ItemProperty|Start-Sleep|Get-Process|Stop-Process|Register-ScheduledTask|Start-BitsTransfer)\b/gi, 3],
    [/\[(System\.)?[A-Z][\w.]+\]::\w+/g, 2], [/\$env:\w+/gi, 3], [/^[ \t]*param\s*\(/im, 3], [/-(eq|ne|lt|gt|le|ge|like|notlike|match|notmatch|replace|join|split|contains|notcontains)\s/gi, 1],
    [/\bfunction\s+[A-Z]\w*-\w+/g, 3], [/\bIEX\b/g, 3], [/\$PSScriptRoot|\$PSVersionTable|\$PSCommandPath|\$_\.\w+|\$true\b|\$false\b|\$null\b/gi, 2], [/\[CmdletBinding/i, 4],
    [/-(ExecutionPolicy|EncodedCommand|WindowStyle|NoProfile|NonInteractive)\b/gi, 3], [/\|\s*(Out-Null|Select-Object|Where-Object|ForEach-Object|%|\?)\s/g, 2]],
  batch: [[/^[ \t]*@?echo\s+(off|on)\b/im, 5], [/^[ \t]*(@?rem(\s|$)|::)/gim, 2], [/^[ \t]*setlocal\b/im, 4], [/%~[dpnxfsatz]*\d/g, 3], [/^[ \t]*goto\s+:?\w+/gim, 2], [/^[ \t]*:[A-Za-z_][\w-]*[ \t]*$/gm, 1],
    [/^[ \t]*@?set\s+(\/[ap]\s+)?"?\w+=/gim, 2], [/%errorlevel%|errorlevel\s+\d/gi, 3], [/^[ \t]*if\s+(\/i\s+)?(not\s+)?(exist|defined|errorlevel|"%|%)/gim, 3], [/^[ \t]*call\s+:?\S/gim, 1], [/%[A-Za-z_]\w*%/g, 1],
    [/^[ \t]*(start\s+(""|\/b|\/min)|pause[ \t]*$|exit\s+\/b|cls[ \t]*$|title\s)/gim, 2], [/!\w+!/g, 1]],
  vbscript: [[/\bCreateObject\s*\(/gi, 3], [/^[ \t]*Dim\s+\w+/gim, 3], [/On\s+Error\s+Resume\s+Next/gi, 4], [/^[ \t]*End\s+(Sub|Function|If|With|Select|Property)\b/gim, 3], [/^[ \t]*(Private\s+|Public\s+)?(Sub|Function)\s+\w+/gim, 2],
    [/^[ \t]*Set\s+\w+\s*=/gim, 2], [/\bThen[ \t]*$/gim, 2], [/\bMsgBox\b/gi, 2], [/\bAttribute\s+VB_Name/gi, 4], [/\b(ChrW?|Asc|Mid|StrReverse)\s*\(/gi, 1], [/^[ \t]*Next[ \t]*$|^[ \t]*Wend[ \t]*$|^[ \t]*Loop[ \t]*$/gim, 1], [/\bWScript\.(Echo|Quit|Sleep|Arguments|ScriptFullName)\b/g, 1], [/&\s*vbCrLf|\bvbCrLf\b|\bNothing\b/g, 2]],
  jscript: [[/new\s+ActiveXObject\s*\(/g, 5], [/\bWScript\.\w+/g, 3], [/\bGetObject\s*\(\s*["']/g, 2], [/\bnew\s+Enumerator\s*\(/g, 3], [/\bWSH\.\w+/g, 2], [/\.Run\s*\(\s*["'][^"']*cmd/gi, 2]],
  javascript: [[/\b(const|let)\s+[\w${}[\], ]+\s*=/g, 2], [/\bfunction\s*\*?\s*[\w$]*\s*\([^)]*\)\s*\{/g, 2], [/=>\s*[{(\w'"`]/g, 2], [/\brequire\s*\(\s*['"]/g, 3], [/^[ \t]*import\s+[\w{*$][^;\n]*\bfrom\s+['"]/gm, 3], [/^[ \t]*import\s+['"][^'"]+['"]/gm, 2],
    [/\bexport\s+(default|const|function|class|async|let)\b/g, 3], [/\bdocument\.(getElementById|querySelector|querySelectorAll|write|createElement|cookie|body|location)\b/g, 3], [/\bwindow\.\w+/g, 1], [/\bconsole\.(log|error|warn)\s*\(/g, 3],
    [/\bmodule\.exports\b/g, 4], [/\bvar\s+[\w$]+\s*=/g, 1], [/===|!==/g, 1], [/\beval\s*\(|String\.fromCharCode\s*\(|\bunescape\s*\(|\batob\s*\(|\bparseInt\s*\(/g, 1], [/\b(async|await)\b/g, 1], [/\$\(\s*['"#.]/g, 1], [/\bnew\s+(Promise|XMLHttpRequest|Date|RegExp|Array|Object)\b/g, 2], [/\.prototype\.\w+\s*=/g, 3], [/^[ \t]*'use strict'|^[ \t]*"use strict"/m, 4]],
  typescript: [[/:\s*(string|number|boolean|any|void|unknown|never)(\[\])?\s*[;,)=|]/g, 2], [/\binterface\s+\w+(\s+extends\s+[\w, ]+)?\s*\{/g, 3], [/^[ \t]*(export\s+)?type\s+\w+(<[^>]+>)?\s*=/gm, 2], [/\b(public|private|protected|readonly)\s+\w+\s*[:?]/g, 2], [/\bimport\s+type\b/g, 3], [/\bas\s+(const|string|number|any)\b/g, 2], [/<\w+>\s*\(/g, 0.5]],
  python: [[/^[ \t]*(async\s+)?def\s+\w+\s*\(.*\)\s*(->\s*[^:]+)?:\s*(#.*)?$/gm, 3], [/^[ \t]*class\s+\w+(\(.*\))?:[ \t]*$/gm, 3], [/^[ \t]*import\s+[\w.]+(\s+as\s+\w+)?(\s*,\s*[\w.]+)*[ \t]*$/gm, 2], [/^[ \t]*from\s+[\w.]+\s+import\s+/gm, 3],
    [/^[ \t]*if\s+__name__\s*==\s*['"]__main__['"]/m, 5], [/\bself\.\w+/g, 1], [/^[ \t]*(elif|except|try|finally|with)\b.*:[ \t]*$/gm, 2], [/\bprint\s*\(/g, 1], [/^[ \t]*@\w+(\.\w+)*(\(.*\))?[ \t]*$/gm, 1], [/\b(True|False|None)\b/g, 0.5], [/^[ \t]*"""|^[ \t]*'''/gm, 1], [/\blambda\s+\w*:/g, 1]],
  perl: [[/^[ \t]*use\s+(strict|warnings|utf8)\s*;/gm, 5], [/\bmy\s+[$@%]\w+/g, 3], [/\$_\b|@ARGV|\$ARGV|%ENV|\$0\b/g, 2], [/^[ \t]*sub\s+\w+\s*\{/gm, 2], [/=~\s*[ms]?\//g, 2], [/\bprint\s+(STDERR|STDOUT)\b/g, 3], [/^[ \t]*package\s+[\w:]+\s*;/m, 3], [/\bchomp\s*\(|\bqw\s*[(\/{]/g, 3]],
  ruby: [[/^[ \t]*require(_relative)?\s+['"][\w\/.-]+['"][ \t]*$/gm, 2], [/^[ \t]*def\s+(self\.)?\w+[?!=]?(\(.*\))?[ \t]*$/gm, 2], [/^[ \t]*end[ \t]*$/gm, 1], [/\bputs\s/g, 2], [/^[ \t]*module\s+[A-Z]\w*[ \t]*$/gm, 2], [/^[ \t]*class\s+[A-Z][\w:]*(\s*<\s*[\w:]+)?[ \t]*$/gm, 2],
    [/\.each(_with_index)?\s+do\s*\|/g, 3], [/\battr_(accessor|reader|writer)\b/g, 4], [/\bdo\s*\|\w+(,\s*\w+)*\|/g, 2], [/^[ \t]*elsif\b/gm, 2], [/#\{[^}]+\}/g, 1]],
  shell: [[/^[ \t]*(export\s+\w+=|\w+=\$\(|if\s+\[\[?\s|fi[ \t]*$|then[ \t]*$|done[ \t]*$|esac[ \t]*$|case\s+.*\s+in[ \t]*$|for\s+\w+\s+in\b|while\s+\[|elif\s+\[)/gm, 2], [/\$\{\w+[:#%}]/g, 1], [/\$\(\s*\w+/g, 1], [/^[ \t]*(sudo|apt-get|apt|yum|dnf|brew|chmod|chown|curl|wget|mkdir|rm\s+-r?f|ln\s+-s|cd|tar|cp|mv|source|\.)\s/gm, 1],
    [/^[ \t]*(function\s+\w+\s*(\(\))?\s*\{|\w+\s*\(\)\s*\{)/gm, 2], [/2>&1|>\s*\/dev\/null/g, 2], [/\bset\s+-[euxo]+\b/g, 3], [/"\$@"|"\$\{?\d\}?"|\$#|\$\?/g, 2]],
  c: [[/^[ \t]*#\s*include\s*[<"][\w\/.]+\.h[>"]/gm, 3], [/^[ \t]*#\s*(define|ifdef|ifndef|endif|pragma|undef)\b/gm, 1], [/\b(int|void|char|unsigned|static|struct|typedef|const|long|short|double|float|size_t|uint\d+_t)\s+\**\w+\s*[[(=;,]/g, 1], [/\b(printf|fprintf|malloc|free|memcpy|memset|sizeof|strlen|strcpy)\s*\(/g, 1], [/\bint\s+main\s*\(/g, 3]],
  cpp: [[/\bstd::\w+/g, 3], [/\b(namespace\s+\w+|template\s*<|public:|private:|protected:|nullptr|cout\s*<<|cerr\s*<<|virtual\s+\w+|operator\s*[^\w\s])/g, 3], [/#\s*include\s*<(iostream|vector|string|map|memory|algorithm|unordered_map|cstdio|cstdlib|thread|mutex)>/g, 4], [/\bclass\s+\w+\s*(final\s*)?(:\s*(public|private|protected)\s+\w+)?\s*\{/g, 2], [/\bauto\s+\w+\s*=/g, 1]],
  objc: [[/^[ \t]*#import\s+[<"]/gm, 4], [/@(interface|implementation|end|property|selector|autoreleasepool|synthesize|protocol)\b/g, 3], [/\bNS[A-Z]\w+\s*\*/g, 2], [/\[\[?\w+\s+alloc\]/g, 3]],
  csharp: [[/^[ \t]*using\s+System(\.[\w.]+)?\s*;/gm, 5], [/^[ \t]*namespace\s+[\w.]+\s*[{;]?[ \t]*$/gm, 2], [/\b(public|private|internal|protected)\s+(static\s+|sealed\s+|abstract\s+|partial\s+)*(class|void|string|int|bool|async|override|readonly|interface|enum|struct)\b/g, 2], [/\bConsole\.Write(Line)?\s*\(/g, 3], [/\bvar\s+\w+\s*=\s*new\s+/g, 1], [/\[DllImport\(/g, 4], [/\{\s*get;\s*(set;)?\s*\}/g, 4]],
  java: [[/^[ \t]*package\s+[\w.]+\s*;/m, 4], [/^[ \t]*import\s+(static\s+)?[\w.]+(\.\*)?\s*;/gm, 2], [/\bpublic\s+(final\s+|abstract\s+)?(class|interface|enum|record)\s+\w+/g, 2], [/\bpublic\s+static\s+void\s+main\s*\(\s*String/g, 4], [/\bSystem\.(out|err)\.print/g, 3], [/@Override\b/g, 2], [/\bthrows\s+\w+(Exception|Error)\b/g, 2]],
  kotlin: [[/^[ \t]*(private\s+|internal\s+|override\s+|suspend\s+)*fun\s+(<[^>]+>\s*)?[\w.]+\s*\(/gm, 3], [/\bval\s+\w+\s*[:=]/g, 1], [/^[ \t]*package\s+[\w.]+[ \t]*$/m, 2], [/\bdata\s+class\b|\bobject\s+\w+\s*\{|\bcompanion\s+object\b/g, 3], [/:\s*(String|Int|Boolean|Unit|Long)\??\s*[=){,]/g, 1]],
  go: [[/^[ \t]*package\s+\w+[ \t]*$/m, 3], [/^[ \t]*import\s+(\(|"[\w\/.-]+")/m, 3], [/^[ \t]*func\s+(\(\w+\s+\*?\w+\)\s*)?\w+\s*\(/gm, 3], [/:=\s*/g, 0.5], [/\bfmt\.\w+\(/g, 2], [/\bif\s+err\s*!=\s*nil\b/g, 4], [/\bgo\s+func\s*\(|\bchan\s+\w+|\bdefer\s+/g, 2]],
  rust: [[/^[ \t]*(pub(\(crate\))?\s+)?(async\s+)?fn\s+\w+\s*(<[^>]*>)?\s*\(/gm, 3], [/^[ \t]*use\s+[\w:]+(::\{[^}]*\})?(::\*)?\s*;/gm, 2], [/\blet\s+mut\s+/g, 3], [/^[ \t]*(pub\s+)?(impl|trait|struct|enum|mod)\s+\w+/gm, 1], [/println!\s*\(|macro_rules!|#\[derive\(|\bvec!\[|format!\s*\(/g, 3], [/->\s*(Result|Option|Self|&?str|u\d+|i\d+|bool|Vec)\b/g, 1], [/\b(&mut\s|Some\(|None\b|Ok\(|Err\()/g, 1]],
  swift: [[/^[ \t]*import\s+(Foundation|UIKit|SwiftUI|Cocoa|AppKit|Combine)[ \t]*$/gm, 5], [/\bfunc\s+\w+\s*(<[^>]+>)?\s*\(/g, 2], [/\b(let|var)\s+\w+\s*:\s*[A-Z]\w*[?!]?/g, 1], [/\bguard\s+let\b|\bif\s+let\b|@objc\b|@IBOutlet\b|@State\b/g, 3]],
  lua: [[/^[ \t]*local\s+(function\s+)?\w+/gm, 2], [/\bfunction\s+[\w.:]+\s*\([^)]*\)[ \t]*$/gm, 1], [/^[ \t]*end[ \t]*$/gm, 0.5], [/\brequire\s*\(?\s*['"][\w.]+['"]\s*\)?/g, 1], [/~=/g, 1], [/\bthen[ \t]*$/gm, 0.5], [/--\[\[/g, 2], [/\bpairs\s*\(|\bipairs\s*\(/g, 3]],
  sql: [[/^[ \t]*(CREATE\s+(TABLE|INDEX|UNIQUE\s+INDEX|VIEW|DATABASE|PROCEDURE|FUNCTION|TRIGGER|SCHEMA)|INSERT\s+INTO|DROP\s+(TABLE|DATABASE|INDEX)|ALTER\s+TABLE|SELECT\s+.+\s+FROM|UPDATE\s+\w+\s+SET|DELETE\s+FROM)\b/gim, 3], [/^[ \t]*(BEGIN\s+TRANSACTION|COMMIT|USE\s+\w+|LOCK\s+TABLES|PRAGMA\s+\w+)\b/gim, 2], [/\b(PRIMARY\s+KEY|FOREIGN\s+KEY|NOT\s+NULL|VARCHAR\s*\(|AUTO_INCREMENT|INTEGER\s+PRIMARY)\b/gi, 2]],
  css: [[/^[ \t]*[.#]?[\w-]+(?:[ \t]*[,>+~][ \t]*[.#:]?[\w-]+|[.#:][\w-]+|[ \t]+[.#]?[\w-]+)*\s*\{[ \t]*$/gm, 1], [/^[ \t]*[\w-]+\s*:\s*[^;{}]+;[ \t]*$/gm, 0.5], [/@media\s|@import\s+url|@font-face|@keyframes/g, 3], [/!important\b/g, 1]],
  markdown: [[/^#{1,6}[ \t]+\S/gm, 0.4], [/\[[^\]]+\]\([^)\s]+\)/g, 1], [/^```/gm, 2], [/^[ \t]*[-*]\s+\[[ x]\]\s/gm, 2], [/^\|(\s*:?-+:?\s*\|)+[ \t]*$/gm, 3]],
  latex: [[/\\(documentclass|usepackage|begin\{document\}|end\{document\}|maketitle)\b/g, 4], [/\\(section|subsection|chapter|cite|label|ref)\{/g, 1], [/^[ \t]*\\(def|edef|gdef|xdef|let|input|newcommand|renewcommand|providecommand|catcode|endinput|ProvidesPackage|ProvidesFile|ProvidesClass|NeedsTeXFormat|makeatletter|makeatother|newif|expandafter|csname|relax)\b/gm, 2], [/\\(expandafter|csname|endcsname|noexpand|futurelet|begingroup|endgroup)\b/g, 1]],
  tcl: [[/^[ \t]*proc[ \t]+[\w:]+[ \t]+\{/gm, 3], [/^[ \t]*package[ \t]+(require|provide)[ \t]/gm, 4], [/^[ \t]*namespace[ \t]+(eval|export|import)[ \t]/gm, 4], [/^[ \t]*set[ \t]+\w+[ \t]+\[/gm, 2], [/\[(expr|llength|lindex|string|info|catch|list)[ \t]/g, 1], [/^[ \t]*(foreach|switch|upvar|uplevel|variable)[ \t]/gm, 1]],
  dockerfile: [[/^[ \t]*FROM\s+[\w.\/:@${}-]+(\s+(AS|as)\s+\w+)?[ \t]*$/m, 5], [/^[ \t]*(RUN|COPY|ADD|ENTRYPOINT|CMD|WORKDIR|ENV|EXPOSE|LABEL|ARG|USER|VOLUME|HEALTHCHECK)\s+/gm, 1]],
  makefile: [[/^\.PHONY\s*:/m, 4], [/\$\((CC|CXX|CFLAGS|MAKE|LDFLAGS|shell|wildcard|patsubst|foreach|addprefix)\b/g, 2], [/^[\w.\-\/$()%]+\s*:(?!=)[^\n]*\n\t\S/gm, 2], [/^[ \t]*\w+\s*[:?+]?=\s/gm, 0.3]],
  yara: [[/^[ \t]*(private\s+|global\s+)*rule\s+\w+(\s*:\s*[\w ]+)?\s*\{?[ \t]*$/gm, 3], [/^[ \t]*(strings|condition|meta)\s*:[ \t]*$/gm, 2], [/^[ \t]*\$\w*\s*=\s*(["{]|\/)/gm, 1], [/^[ \t]*import\s+"(pe|elf|math|hash|dotnet|cuckoo|magic)"/gm, 3]],
};
const LANG_OF = {
  shell: 'shell', powershell: 'powershell', batch: 'batch', vbscript: 'vbscript', vbe_jse: 'vbscript-encoded', jscript: 'jscript', javascript: 'javascript', typescript: 'typescript', python: 'python', perl: 'perl', ruby: 'ruby', php: 'php', lua: 'lua', applescript: 'applescript', tcl: 'tcl', awk: 'awk',
  hta: 'html', html: 'html', wsf: 'xml', msbuild: 'xml', xsl: 'xml', xml: 'xml', plist_xml: 'xml', task_xml: 'xml', office_xml2003: 'xml', svg: 'xml', settingcontent: 'xml', library_ms: 'xml', webloc: 'xml', json: 'json', yaml: 'yaml', sigma: 'yaml', toml: 'toml',
  ini: 'ini', inf: 'ini', url: 'ini', scf: 'ini', desktop_entry: 'ini', reg: 'reg', csv: 'csv', sql: 'sql', dockerfile: 'dockerfile', makefile: 'makefile', yara: 'yara', c: 'c', cpp: 'cpp', objc: 'objective-c', csharp: 'csharp', java: 'java', kotlin: 'kotlin', go: 'go',
  rust: 'rust', swift: 'swift', css: 'css', markdown: 'markdown', latex: 'latex', diff: 'diff', iqy: 'iqy', sylk: 'sylk', eml: 'email', mbox: 'email', mhtml: 'email', pem: 'pem', pgp_armor: 'pgp', intel_hex: 'intel-hex', srec: 'srec', base64: 'base64', hexdump: 'hex', text: 'text',
};

function scoreLang(text, rules) {
  let s = 0;
  for (const [re, w] of rules) {
    if (re.global) {
      re.lastIndex = 0;
      let c = 0;
      while (c < 8 && re.exec(text)) { c++; if (re.lastIndex === 0) break; }
      re.lastIndex = 0;
      s += c * w;
    } else if (re.test(text)) s += w;
  }
  return s;
}

function hexLinesOk(lines, re, checksum) {
  const real = lines.filter((l) => l.trim());
  if (real.length < 1) return false;
  const sample = real.slice(0, 64);
  if (!sample.every((l) => re.test(l.trim()))) return false;
  return checksum(sample[0].trim());
}
const ihexSum = (l) => {
  const bytes = l.slice(1).match(/../g).map((x) => parseInt(x, 16));
  return bytes.length === bytes[0] + 5 && (bytes.reduce((a, c) => a + c, 0) & 0xff) === 0;
};
const srecSum = (l) => {
  const bytes = l.slice(2).match(/../g).map((x) => parseInt(x, 16));
  if (bytes.length !== bytes[0] + 1) return false;
  return ((bytes.slice(0, -1).reduce((a, c) => a + c, 0) & 0xff) ^ 0xff) === bytes[bytes.length - 1];
};

function decodeBlob(clean) {
  // Base64 / base64url
  if (clean.length >= 32 && /^[A-Za-z0-9+/_-]+={0,2}$/.test(clean) && clean.length % 4 !== 1 && /[A-Za-z]/.test(clean) && /\d|[+/]/.test(clean)) {
    try {
      const s = clean.slice(0, 8192 - (8192 % 4)).replace(/-/g, '+').replace(/_/g, '/');
      const padded = s + '==='.slice((s.length + 3) % 4);
      const bin = typeof atob === 'function' ? atob(padded.slice(0, padded.length - (padded.length % 4))) : '';
      const out = new Uint8Array(bin.length);
      for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
      return { kind: 'base64', bytes: out };
    } catch { /* not base64 */ }
  }
  if (clean.length >= 32 && clean.length % 2 === 0 && /^[0-9a-fA-F]+$/.test(clean)) {
    const len = Math.min(clean.length, 16384) >> 1;
    const out = new Uint8Array(len);
    for (let i = 0; i < len; i++) out[i] = parseInt(clean.substr(i * 2, 2), 16);
    return { kind: 'hex', bytes: out };
  }
  return null;
}

function classifyText(t) {
  const text = t.text;
  const head = text.slice(0, 16384);
  const trimmed = head.replace(/^[\s\u00a0]+/, '');
  const R = (id, extra = {}) => {
    const r = hit(id, { how: 'text content', confidence: 'medium', ...extra });
    r.textual = true;
    r.textEncoding = t.encoding;
    if (!r.language && LANG_OF[id]) r.language = LANG_OF[id];
    r.detail = [extra.detail, t.encoding].filter(Boolean).join('; ');
    return r;
  };
  // 1. shebang
  const sb = head.match(/^#!\s*(\S+)(?:[ \t]+(\S+))?(?:[ \t]+(\S+))?/);
  if (sb) {
    let interp = sb[1].split('/').pop();
    if (interp === 'env') interp = (sb[2] === '-S' ? sb[3] : sb[2]) || '';
    interp = trimEndChars((interp || ''), (c) => c === 46 || (c >= 48 && c <= 57));
    const map = { rc: 'shell', sh: 'shell', bash: 'shell', zsh: 'shell', ksh: 'shell', dash: 'shell', csh: 'shell', tcsh: 'shell', fish: 'shell', ash: 'shell', busybox: 'shell', python: 'python', pypy: 'python', perl: 'perl', ruby: 'ruby', node: 'javascript', nodejs: 'javascript', deno: 'javascript', bun: 'javascript', php: 'php', pwsh: 'powershell', powershell: 'powershell', osascript: 'applescript', lua: 'lua', luajit: 'lua', tclsh: 'tcl', wish: 'tcl', expect: 'tcl', awk: 'awk', gawk: 'awk', nawk: 'awk', make: 'makefile', 'ts-node': 'typescript' };
    const id = map[interp];
    if (id) return R(id, { how: `shebang line "${head.split(/\r?\n/)[0].slice(0, 80)}"`, confidence: 'high', type: `${TYPES[id].type} (shebang: ${interp})` });
  }
  // 2. unambiguous text prefixes
  if (/^#@~\^/.test(trimmed)) return R('vbe_jse', { how: '"#@~^" encoded script marker', confidence: 'high' });
  if (/^\{\\rt/.test(trimmed)) return R('rtf', { how: '"{\\rt" header', confidence: 'high' });
  const pem = head.match(/^-----BEGIN ([A-Z0-9 ]+)-----\s*$/m);
  if (pem && head.slice(0, pem.index).split(/\r?\n/).every((l) => !l.trim() || /^[\w ./-]+:|^\s|^Bag Attributes|^subject=|^issuer=|^Proc-Type|^DEK-Info/i.test(l))) {
    const label = pem[1];
    const blocks = (text.match(/^-----BEGIN [A-Z0-9 ]+-----/gm) || []).length;
    const d = `${blocks} PEM block${blocks > 1 ? 's' : ''}`;
    if (/^PGP /.test(label)) return R('pgp_armor', { how: `ASCII armor "-----BEGIN ${label}-----"`, confidence: 'high', type: `OpenPGP armored ${label.slice(4).toLowerCase()}` });
    if (label === 'OPENSSH PRIVATE KEY') return R('openssh_key', { how: 'PEM armor "OPENSSH PRIVATE KEY"', confidence: 'high', type: 'OpenSSH private key' });
    if (label === 'AGE ENCRYPTED FILE') return R('age', { how: 'armor "AGE ENCRYPTED FILE"', confidence: 'high' });
    const kinds = { CERTIFICATE: 'certificate', 'X509 CRL': 'certificate revocation list', 'CERTIFICATE REQUEST': 'certificate request', 'NEW CERTIFICATE REQUEST': 'certificate request', 'PRIVATE KEY': 'private key (PKCS#8)', 'ENCRYPTED PRIVATE KEY': 'encrypted private key (PKCS#8)', 'RSA PRIVATE KEY': 'RSA private key', 'EC PRIVATE KEY': 'EC private key', 'DSA PRIVATE KEY': 'DSA private key', 'PUBLIC KEY': 'public key', 'RSA PUBLIC KEY': 'RSA public key', PKCS7: 'PKCS#7 structure', CMS: 'CMS structure', 'DH PARAMETERS': 'DH parameters', 'EC PARAMETERS': 'EC parameters', 'TRUSTED CERTIFICATE': 'trusted certificate' };
    return R('pem', { how: `PEM armor "-----BEGIN ${label}-----"`, confidence: 'high', type: `PEM ${kinds[label] || label.toLowerCase()}`, detail: d + (/Proc-Type: 4,ENCRYPTED/.test(head) ? '; encrypted' : '') });
  }
  if (/^---- BEGIN SSH2 PUBLIC KEY ----/.test(trimmed)) return R('ssh2_pub', { how: '"---- BEGIN SSH2 PUBLIC KEY ----" header', confidence: 'high' });
  if (/^PuTTY-User-Key-File-\d+:/.test(trimmed)) return R('ppk', { how: `"${trimmed.match(/^PuTTY-User-Key-File-\d+/)[0]}" header`, confidence: 'high' });
  if (/^(ssh-(rsa|dss|ed25519)|ecdsa-sha2-nistp\d+|sk-(ssh-ed25519|ecdsa-sha2-nistp256)@openssh\.com) AAAA[A-Za-z0-9+/]+=*/m.test(head.split(/\r?\n/).slice(0, 3).join('\n'))) return R('ssh_pub', { how: 'OpenSSH public key line ("ssh-..." / "ecdsa-..." + base64)', confidence: 'high' });
  const lines = head.split(/\r?\n/);
  if (/^:[0-9A-Fa-f]{10}/.test(trimmed) && hexLinesOk(lines, /^:[0-9A-Fa-f]{10,}$/, ihexSum)) return R('intel_hex', { how: 'every line is an Intel HEX record, first record checksum valid', confidence: 'high' });
  if (/^S[0-9][0-9A-Fa-f]{6}/.test(trimmed) && hexLinesOk(lines, /^S[0-9][0-9A-Fa-f]{6,}$/, srecSum)) return R('srec', { how: 'every line is an S-record, first record checksum valid', confidence: 'high' });
  if (/^\[InternetShortcut\]/im.test(trimmed.slice(0, 200))) return R('url', { how: '"[InternetShortcut]" section', confidence: 'high', detail: (head.match(/^URL=(.*)$/m) || ['', ''])[1] ? `target ${(head.match(/^URL=(.*)$/m) || ['', ''])[1].trim()}` : '' });
  if (/^\[Shell\]/i.test(trimmed) && /^Command\s*=/im.test(head)) return R('scf', { how: '"[Shell]" section with Command=', confidence: 'high' });
  if (/^\[Desktop Entry\]/.test(trimmed)) return R('desktop_entry', { how: '"[Desktop Entry]" section', confidence: 'high', detail: (head.match(/^Exec=(.*)$/m) || ['', ''])[1] ? `runs ${(head.match(/^Exec=(.*)$/m) || ['', ''])[1].trim()}` : '' });
  if (/^(Windows Registry Editor Version \d|REGEDIT4)/.test(trimmed)) return R('reg', { how: `"${trimmed.split(/\r?\n/)[0].trim()}" header`, confidence: 'high' });
  if (/^WEB\r?\n1\r?\n(https?|ftp|file):/i.test(trimmed)) return R('iqy', { how: '"WEB / 1 / URL" web query header', confidence: 'high' });
  if (/^ID;P/.test(trimmed)) return R('sylk', { how: '"ID;P" record', confidence: 'high' });
  if (/^# Disk DescriptorFile/.test(trimmed)) return R('vmdk', { how: '"# Disk DescriptorFile" text descriptor', confidence: 'high', type: 'VMware virtual disk descriptor (VMDK)' });
  if (/^#EXTM3U/.test(trimmed)) return R('m3u', { how: '"#EXTM3U" header', confidence: 'high' });
  if (/^WEBVTT/.test(trimmed)) return R('webvtt', { how: '"WEBVTT" header', confidence: 'high' });
  if (/^BEGIN:VCALENDAR/i.test(trimmed)) return R('ical', { how: '"BEGIN:VCALENDAR"', confidence: 'high' });
  if (/^BEGIN:VCARD/i.test(trimmed)) return R('vcard', { how: '"BEGIN:VCARD"', confidence: 'high' });
  if (/^\d+\r?\n\d\d:\d\d:\d\d[,.]\d{3} --> \d\d:\d\d:\d\d[,.]\d{3}/.test(trimmed)) return R('srt', { how: 'numbered cue with "-->" timing line', confidence: 'high' });
  if (/^%!PS/.test(trimmed)) return R('postscript', { how: '"%!PS" header', confidence: 'high' });
  if (/^%!/.test(text)) return R('postscript', { how: `"${text.split(/\r?\n/)[0].slice(0, 40)}" header (PostScript comment marker)`, confidence: 'medium' });
  if (/^push\s+graphic-context\b/i.test(trimmed) || /^viewbox\s+\d+\s+\d+\s+\d+\s+\d+/im.test(trimmed.slice(0, 200))) return R('mvg', { how: '"push graphic-context" / "viewbox" drawing commands', confidence: 'high', detail: /\b(url\(|https?:|\|)/.test(head) ? 'references external URLs or commands (delegate abuse pattern)' : '' });
  if (/^\/\/ <!-- <mdb:mork/.test(trimmed)) return R('mork', { how: '"<mdb:mork" header', confidence: 'high' });
  if (/^#usda \d/.test(trimmed)) return R('usda', { how: '"#usda" header', confidence: 'high' });
  if (/^SplineFontDB:/.test(trimmed)) return R('sfd', { how: '"SplineFontDB:" header', confidence: 'high' });
  if (/^StartFontMetrics\s/.test(trimmed)) return R('afm', { how: '"StartFontMetrics" keyword', confidence: 'high' });
  if (/^\*PPD-Adobe:/.test(trimmed)) return R('ppd', { how: '"*PPD-Adobe:" keyword', confidence: 'high' });
  if (/^<%[@=\s!-]/.test(trimmed) && /%>/.test(head)) {
    const lang = /<%@\s*page[^%]*language\s*=\s*"?java/i.test(head) || /<%@\s*page\s+import=/i.test(head) ? 'java' : /language\s*=\s*"?c#/i.test(head) ? 'csharp' : 'vbscript';
    return R('server_page', { how: '"<%" server-side code delimiters', confidence: 'high', language: lang, detail: /\b(eval|execute|Server\.CreateObject|WScript\.Shell|Runtime\.getRuntime|ProcessStartInfo|cmd\.exe)\b/i.test(head) ? 'executes code or commands (web shell pattern)' : '' });
  }
  if (/^<\?php/i.test(trimmed) || (/<\?php\s/i.test(head) && !/^<(!DOCTYPE|html)/i.test(trimmed))) return R('php', { how: '"<?php" open tag', confidence: 'high' });
  // mail
  if (/^From [^\s]+ +\w{3} \w{3} [ \d]\d \d\d:\d\d(:\d\d)? \d{4}/.test(trimmed) || (/^From \S+/.test(trimmed) && /\r?\n(From|Return-Path|Received|Date|Subject|To):\s/i.test(head.slice(0, 800)))) return R('mbox', { how: '"From " separator line followed by mail headers', confidence: 'high', detail: `${(text.match(/^From \S/gm) || []).length} messages in the sample` });
  const hdrBlock = trimmed.split(/\r?\n\r?\n/)[0] || '';
  const hdrLines = hdrBlock.split(/\r?\n/).filter((l) => l.trim());
  if (hdrLines.length >= 2 && hdrLines.every((l) => /^[\w-]+:/.test(l) || /^[ \t]/.test(l))) {
    const known = new Set(hdrLines.map((l) => (l.match(/^([\w-]+):/) || ['', ''])[1].toLowerCase()).filter(Boolean));
    const mailish = ['from', 'to', 'subject', 'date', 'received', 'message-id', 'mime-version', 'return-path', 'delivered-to', 'reply-to', 'cc', 'x-mailer', 'dkim-signature', 'authentication-results'].filter((h) => known.has(h)).length;
    if (mailish >= 2 || (known.has('mime-version') && known.has('content-type'))) {
      if (/multipart\/related/i.test(hdrBlock) && (known.has('snapshot-content-location') || /text\/html/i.test(head))) return R('mhtml', { how: 'MIME headers with multipart/related and HTML body', confidence: 'high' });
      const att = (text.match(/Content-Disposition:\s*attachment/gi) || []).length;
      return R('eml', { how: `RFC 5322 header block (${[...known].filter((h) => ['from', 'to', 'subject', 'date', 'received', 'message-id', 'mime-version'].includes(h)).join(', ')})`, confidence: 'high', detail: att ? `${att} attachment${att > 1 ? 's' : ''} in the sample` : '' });
    }
  }
  if (/^This is [^\n]*produced by makeinfo/.test(trimmed) || /^\x1f\r?\nFile: [^,]+,\s+Node:/m.test(head.slice(0, 4000))) return R('texinfo', { how: '"produced by makeinfo" banner / node separators', confidence: 'high' });
  if (/^(diff --git |Index: \S.*\r?\n={10,}|--- \S.*\r?\n\+\+\+ \S)/.test(trimmed) || (/^(diff -|--- \S[^\n]*\r?\n\+\+\+ \S)/m.test(head.slice(0, 4096)) && /^@@ -\d+(,\d+)? \+\d+(,\d+)? @@/m.test(head))) return R('diff', { how: 'unified diff headers', confidence: 'high' });
  // 3. markup
  const markup = trimmed.replace(/^(<\?xml[^>]*\?>\s*|<!--[\s\S]*?-->\s*|<!DOCTYPE[^>]*>\s*|<\?[\w-]+[^>]*\?>\s*)+/i, '');
  if (/^<(\?xml|!DOCTYPE|!--|[A-Za-z])/i.test(trimmed)) {
    const root = (markup.match(/^<([A-Za-z_][\w:.-]*)/) || ['', ''])[1];
    const rootL = root.toLowerCase();
    const scripted = /<script[\s>]/i.test(text);
    if (/<hta:application/i.test(head)) return R('hta', { how: '<HTA:APPLICATION> element', confidence: 'high' });
    if (rootL === 'svg' || (/^<!DOCTYPE svg/i.test(trimmed.replace(/^<\?xml[^>]*\?>\s*/, '')))) return R('svg', { how: '<svg> root element', confidence: 'high', detail: scripted ? 'contains script' : /\bon(load|click|mouseover)\s*=/i.test(text) ? 'contains event handler attributes' : '' });
    if (rootL === 'html' || /^<!DOCTYPE html/i.test(trimmed.replace(/^(<!--[\s\S]*?-->\s*)+/, '')) || /^<(head|body|meta|title|script|div|iframe|form|style|link)\b/i.test(markup)) {
      const notes = [];
      if (scripted) notes.push('contains script');
      if (/<iframe[\s>]/i.test(text)) notes.push('contains iframe');
      if (/<form[\s>][\s\S]*?type=["']?password/i.test(text)) notes.push('contains a password form');
      if (/<meta[^>]+http-equiv=["']?refresh/i.test(text)) notes.push('meta refresh redirect');
      if (/\b(atob|unescape|fromCharCode)\s*\(/.test(text) && /\b(document\.write|eval|location)\b/.test(text)) notes.push('decodes and runs content');
      if (/\b(msSaveOrOpenBlob|download\s*=|new\s+Blob\s*\()/.test(text)) notes.push('builds a file download in the page');
      return R('html', { how: rootL === 'html' ? '<html> root element' : /^<!DOCTYPE html/i.test(trimmed) ? '<!DOCTYPE html> declaration' : `<${root}> element at the start`, confidence: 'high', detail: notes.join(', ') });
    }
    if (rootL === 'plist') {
      if (/<key>URL<\/key>/.test(head) && head.length < 2000) return R('webloc', { how: '<plist> with a single URL key', confidence: 'high' });
      return R('plist_xml', { how: '<plist> root element', confidence: 'high' });
    }
    if (/^(job|package)$/.test(rootL) && /<script[\s>]/i.test(head)) return R('wsf', { how: `<${root}> root with <script> elements`, confidence: 'high', type: 'Windows Script File (WSF)' });
    if (/^(scriptlet|component)$/.test(rootL)) return R('wsf', { how: `<${root}> root element`, confidence: 'high', type: 'Windows scriptlet (SCT / WSC)' });
    if (rootL === 'project' && /xmlns=["']http:\/\/schemas\.microsoft\.com\/developer\/msbuild/i.test(head)) return R('msbuild', { how: '<Project> with the MSBuild namespace', confidence: 'high', detail: /<UsingTask[\s\S]*?<Code[\s>]/i.test(text) ? 'contains inline task code' : '' });
    if (rootL === 'project' && /<(PropertyGroup|ItemGroup|Target)[\s>]/.test(head)) return R('msbuild', { how: '<Project> with PropertyGroup / ItemGroup / Target', confidence: 'medium' });
    if (rootL === 'task' && /schemas\.microsoft\.com\/windows\/2004\/02\/mit\/task/i.test(head)) return R('task_xml', { how: '<Task> with the task scheduler namespace', confidence: 'high', detail: (text.match(/<Command>([^<]*)<\/Command>/) || ['', ''])[1] ? `runs ${(text.match(/<Command>([^<]*)<\/Command>/) || ['', ''])[1]}` : '' });
    if (/^xsl:(stylesheet|transform)$/.test(rootL) || (/^(stylesheet|transform)$/.test(rootL) && /XSL\/Transform/.test(head))) return R('xsl', { how: `<${root}> root element`, confidence: 'high', detail: /<msxsl:script/i.test(text) ? 'contains msxsl:script code' : '' });
    if (/<\?mso-application\s+progid=["'](Word\.Document|Excel\.Sheet|PowerPoint\.Show)/i.test(head)) return R('office_xml2003', { how: '<?mso-application?> processing instruction', confidence: 'high', type: `Office 2003 XML ${/Excel/i.test(RegExp.$1) ? 'spreadsheet' : /Word/i.test(RegExp.$1) ? 'document' : 'presentation'}` });
    if (rootL === 'pcsettings') return R('settingcontent', { how: '<PCSettings> root element', confidence: 'high' });
    if (rootL === 'librarydescription' || rootL === 'searchconnectordescription') return R('library_ms', { how: `<${root}> root element`, confidence: 'high' });
    if (/^<\?xml/i.test(trimmed) || root) {
      if (/<(html|body|head)[\s>]/i.test(head) && !/^<\?xml/i.test(trimmed)) return R('html', { how: 'HTML elements', detail: scripted ? 'contains script' : '' });
      const kinds = { rss: 'RSS feed (XML)', feed: 'Atom feed (XML)', kml: 'KML geodata (XML)', gpx: 'GPX track (XML)', 'xs:schema': 'XML schema', assembly: 'Application manifest (XML)', configuration: '.NET configuration (XML)', manifest: 'Android manifest (XML)', 'office:document': 'OpenDocument flat XML', 'w:document': 'WordprocessingML document (XML)', 'rdf:rdf': 'RDF document (XML)' };
      if (root || /^<\?xml/i.test(trimmed)) return R('xml', { how: root ? `XML root element <${root}>` : 'XML declaration', confidence: /^<\?xml/i.test(trimmed) ? 'high' : 'medium', type: kinds[rootL] || 'XML document' });
    }
  }
  // 4. JSON
  if (/^[[{]/.test(trimmed)) {
    let json = false;
    if (t.whole) { try { JSON.parse(text); json = true; } catch { /* not JSON */ } }
    else json = /^(\{\s*("(\\.|[^"\\])*"\s*:|\})|\[\s*([[{"\d\]-]|true|false|null))/.test(trimmed);
    if (json) {
      const kind = /"nbformat"\s*:/.test(head) && /"cells"\s*:/.test(head) ? 'Jupyter notebook (JSON)' : /"manifest_version"\s*:/.test(head) ? 'Browser extension manifest (JSON)' : /^\{\s*"log"\s*:\s*\{/.test(trimmed) ? 'HTTP archive (HAR, JSON)' : /"type"\s*:\s*"(FeatureCollection|Feature)"/.test(head) ? 'GeoJSON document' : /^\{\s*"version"\s*:\s*3\s*,[\s\S]*"mappings"/.test(trimmed) ? 'Source map (JSON)' : 'JSON document';
      return R('json', { how: t.whole ? 'parses as JSON' : 'JSON structure at the start (file larger than the sample)', confidence: t.whole ? 'high' : 'medium', type: kind });
    }
    const jl = lines.filter((l) => l.trim());
    if (jl.length >= 2 && jl.slice(0, 20).every((l, i, arr) => { if (i === arr.length - 1 && !t.whole) return true; try { JSON.parse(l); return true; } catch { return false; } })) return R('json', { how: 'every line parses as JSON', type: 'JSON lines (NDJSON)' });
  }
  // 5. scored languages
  const sc = {};
  for (const [lang, rules] of Object.entries(LANG_RULES)) sc[lang] = scoreLang(head, rules);
  const strongBatch = /^\s*@?echo\s+(off|on)\b|^\s*setlocal\b|%~[dpnxfs]*\d|^\s*(@?rem\s|::)|^\s*goto\s+:?\w+|^\s*@?set\s+(\/[ap]\s+)?"?\w+=|^\s*if\s+(not\s+)?(exist|errorlevel|defined)\b/im.test(head);
  if (!strongBatch) sc.batch = 0;
  const jsSyntax = /\b(var|function|let|const)\b|;\s*$/m.test(head);
  if (!jsSyntax || !/new\s+ActiveXObject|WScript\.|GetObject\s*\(|new\s+Enumerator/.test(head)) sc.jscript = 0;
  else sc.jscript += 4;
  if (sc.cpp > 0) sc.cpp += sc.c;
  if (sc.objc > 2) sc.objc += sc.c;
  sc.typescript = sc.typescript >= 4 && sc.javascript >= 2 ? sc.typescript + sc.javascript : 0;
  if (/^\s*title\s*:/m.test(head) && /^\s*logsource\s*:/m.test(head) && /^\s*detection\s*:/m.test(head)) return R('sigma', { how: 'YAML with title, logsource and detection keys', confidence: 'high' });
  if (/^\s*\[(Version|DefaultInstall[\w.]*|Strings|SourceDisksFiles|Manufacturer)\]\s*$/im.test(head) && /^\s*Signature\s*=\s*"?\$(Windows NT|Chicago|Windows 95)\$/im.test(head)) return R('inf', { how: '[Version] section with Signature="$Windows NT$"', confidence: 'high', type: 'Setup information file (INF)' });
  if (/^\s*\[autorun\]\s*$/im.test(head)) return R('inf', { how: '[autorun] section', confidence: 'high', type: 'Autorun configuration (autorun.inf)' });
  const ranked = Object.entries(sc).sort((a, b2) => b2[1] - a[1]);
  const [best, bestScore] = ranked[0];
  if (bestScore >= 4 || (bestScore >= 3 && ['powershell', 'batch', 'jscript', 'vbscript', 'python', 'perl', 'c', 'cpp', 'go', 'rust', 'dockerfile', 'yara', 'latex', 'csharp', 'java', 'sql'].includes(best))) {
    const top = ranked.filter(([, s]) => s > 0).slice(0, 3).map(([l, s]) => `${l} ${s.toFixed(0)}`).join(', ');
    return R(best, { how: `language markers (${top})`, confidence: bestScore >= 8 ? 'high' : 'medium' });
  }
  // 6. Base64 / hex blobs
  const clean = text.replace(/\s+/g, '');
  if (clean.length >= 32 && clean.length > text.trim().length * 0.8) {
    const blob = decodeBlob(clean);
    if (blob && blob.bytes.length >= 8) {
      let inner = detect(blob.bytes, false);
      if (!inner) { const tt = looksLikeText(blob.bytes); if (tt && tt.text.trim()) inner = classifyText(tt); }
      const id = blob.kind === 'base64' ? 'base64' : 'hexdump';
      if (inner || blob.kind === 'hex' || /[+/]/.test(clean)) {
        return R(id, { how: `${blob.kind === 'base64' ? 'Base64' : 'hexadecimal'} alphabet only (${clean.length} characters)`, detail: inner ? `decodes to ${inner.type}${inner.textEncoding ? ` (${inner.textEncoding})` : ''}` : 'decodes to unrecognised binary data', decoded: inner ? inner.type : undefined, decodedId: inner ? inner.id : undefined });
      }
    }
  }
  // 7. structured text fallbacks
  if (/^---\s*$/m.test(head.split(/\r?\n/)[0] || '') || (lines.filter((l) => /^\s*[\w.-]+:(\s|$)/.test(l) || /^\s*-\s+\S/.test(l)).length >= Math.max(3, lines.filter((l) => l.trim() && !/^\s*#/.test(l)).length * 0.8) && !/[{};]\s*$/m.test(head))) return R('yaml', { how: 'key: value / list lines throughout' });
  if (/^\s*\[[\w .:"-]+\]\s*$/m.test(head) && /^\s*[\w.-]+\s*=\s*("[^"]*"|'[^']*'|\d|true|false|\[)/m.test(head) && !/^\s*[\w.-]+\s*=\s*[^"'\d[tf\s]/m.test(head)) return R('toml', { how: '[table] headers with typed key = value pairs' });
  if (/^\s*\[[\w .:-]+\]\s*$/m.test(head) && /^\s*[\w.$-]+\s*=/m.test(head)) return R('ini', { how: '[section] headers with key = value lines' });
  for (const delim of [',', ';', '\t', '|']) {
    const ls = lines.filter((l) => l.length).slice(0, 10);
    if (ls.length < 2) break;
    const counts = ls.map((l) => l.split(delim).length - 1);
    if (counts[0] >= 1 && counts.every((c, i) => c === counts[0] || (i === counts.length - 1 && !t.whole))) {
      if (delim !== ',' || counts[0] >= 1) return R('csv', { how: `${counts[0] + 1} columns separated by ${delim === '\t' ? 'tabs' : `"${delim}"`} on every line`, type: delim === '\t' ? 'TSV text' : 'CSV text' });
    }
  }
  if (sc[best] >= 2) return R(best, { how: `weak language markers (${best} ${sc[best].toFixed(0)})`, confidence: 'low' });
  return R('text', { how: 'printable text without a recognisable structure' });
}

// ---------------------------------------------------------------------------
// End-of-format computation and secondary findings
// ---------------------------------------------------------------------------
const PE_IDS = new Set(['pe', 'pe_dll', 'pe_driver', 'pe_efi', 'pe_dotnet', 'linux_kernel_x86']);
const ELF_IDS = new Set(['elf', 'elf_so', 'elf_obj', 'elf_core']);
const END_BASIS = {
  png: 'IEND chunk', apng: 'IEND chunk', jpeg: 'EOI marker', gif: 'trailer byte', bmp: 'BMP file size field', sevenzip: 'next header offset and size', sqlite: 'page size x page count',
  iso: 'volume space size', udf: 'volume space size', cab: 'cabinet size field', tar: 'end-of-archive blocks', pdf: 'last %%EOF marker', ico: 'last image entry', cur: 'last image entry', icns: 'icns size field',
  uimage: 'header image size', squashfs: 'bytes_used field', cramfs: 'size field', romfs: 'size field', swf: 'file length field', webp: 'RIFF size field', wav: 'RIFF size field', avi: 'RIFF size field', riff: 'RIFF size field',
  ani: 'RIFF size field', rmid: 'RIFF size field', sf2: 'RIFF size field', dls: 'RIFF size field', cdxa: 'RIFF size field', aiff: 'FORM size field', iff: 'FORM size field',
  mp4: 'top-level boxes', m4a: 'top-level boxes', mov: 'top-level boxes', '3gp': 'top-level boxes', heif: 'top-level boxes', avif: 'top-level boxes', cr3: 'top-level boxes', isobmff: 'top-level boxes',
};

function computeEnd(b, res) {
  if (res.startOffset) return { end: 0, basis: '' };
  if (PE_IDS.has(res.id)) {
    const pe = parsePe(b, 0);
    if (pe) return { end: pe.imageEnd, basis: pe.certEnd && pe.certEnd >= pe.sectionsEnd ? 'certificate table' : 'last section' };
  }
  if (ELF_IDS.has(res.id)) { const e = parseElf(b, 0); if (e) return { end: e.end, basis: 'section and segment tables' }; }
  if (res.id === 'macho') { const m = parseMachO(b, 0); if (m) return { end: m.end, basis: 'segment load commands' }; }
  if (res.id === 'macho_fat') { const f = parseFat(b); if (f) return { end: f.end, basis: 'last architecture slice' }; }
  if (res.container === 'zip' && res.id !== 'zip_sfx' && res.id !== 'crx' && res.id !== 'jmod') { const z = findZipEocd(b); if (z) return { end: z.end, basis: 'end of central directory record' }; }
  if (res.end) return { end: res.end, basis: END_BASIS[res.id] || 'format size fields' };
  return { end: 0, basis: '' };
}

function identifyTail(tail) {
  if (!tail.length) return null;
  if (u32(tail, 4) === 0xdeadbeef && hasAscii(tail, 'NullsoftInst', 8)) return { type: 'Self-extracting installer payload', id: 'installer_payload' };
  const r = detect(tail, false);
  if (r) return r;
  const t = looksLikeText(tail.subarray(0, Math.min(tail.length, TEXT_SAMPLE)));
  if (t && t.text.trim()) return classifyText(t);
  return null;
}

const NO_SCAN_IDS = new Set(['sevenzip', 'rar', 'rar_old', 'gzip', 'bzip2', 'xz', 'lzma', 'lzip', 'lz4', 'lz4_legacy', 'zstd', 'zlib', 'compress_z', 'lha', 'arj', 'ace', 'cab', 'iscab', 'cpio', 'rpm', 'xar', 'stuffit', 'alz', 'egg_archive', 'zpaq', 'snappy', 'mozlz4', 'git_pack', 'tar', 'ar', 'ar_coff', 'deb', 'pst', 'evtx', 'kernel_dump', 'minidump', 'hiberfil', 'pcap', 'pcapng', 'base64', 'hexdump']);

function pairHits(b, table) {
  const first = new Uint8Array(256);
  for (let k = 0; k < 65536; k++) if (table[k]) first[k >> 8] = 1;
  const n = b.length - 1;
  const hits = [];
  for (let i = 1; i < n; i++) {
    if (first[b[i]] === 0) continue;
    if (table[(b[i] << 8) | b[i + 1]] !== 0) hits.push(i);
  }
  return hits;
}
function runPairScan(b, table, handlers) {
  const hits = pairHits(b, table);
  let next = 0;
  for (const i of hits) {
    if (i < next) continue;
    const skip = handlers[table[(b[i] << 8) | b[i + 1]]](i);
    next = i + (skip > 1 ? skip : 1);
  }
}
// RAR main header CRC check (RAR4: CRC16 = low 16 bits of CRC32 over the
// header after its CRC field; RAR5: CRC32 over the header size + header).
function rarHeaderOk(b, i) {
  if (b[i + 6] === 0) {
    const h = i + 7;
    const size = u16(b, h + 5);
    if (b[h + 2] !== 0x73 || size < 7 || h + size > b.length) return false;
    return (crc32(b, h + 2, h + size) & 0xffff) === u16(b, h);
  }
  if (b[i + 6] === 1 && b[i + 7] === 0) {
    const h = i + 8;
    let p = h + 4;
    let size = 0;
    let shift = 0;
    for (let k = 0; k < 3 && p < b.length; k++) { const c = b[p++]; size |= (c & 0x7f) << shift; shift += 7; if (!(c & 0x80)) break; }
    if (size < 1 || size > 0x100000 || p + size > b.length || b[p] !== 1) return false;
    return crc32(b, h + 4, p + size) === u32(b, h);
  }
  return false;
}
const SIG_OLE = bytesOf('d0cf11e0a1b11ae1');
const SIG_7Z = bytesOf('377abcaf271c');
// Embedded executables / archives / PDFs at non-zero offsets (validated parses only).
function scanEmbedded(b, res, add) {
  const n = b.length;
  // One linear pass: a 64K table maps the first two bytes of each candidate
  // signature to its handler; handlers validate the full structure.
  const handlers = [null];
  const table = new Uint8Array(65536);
  const find = (first, second, cb) => {
    handlers.push(cb);
    table[(first << 8) | second] = handlers.length - 1;
  };
  find(0x4d, 0x5a, (i) => {
    const sub = b.subarray(i);
    const pe = parsePe(sub, 0);
    if (pe && !pe.machineUnknown && pe.nsec > 0 && pe.nsec <= 96) {
      add({ kind: 'offset', type: classifyPe(sub, pe).type, offset: i, length: Math.min(pe.imageEnd, n - i), how: `MZ header with PE signature at ${hx(i + pe.lf)}, optional header magic ${hx(pe.magic)}` });
      return 2;
    }
    return 1;
  });
  find(0x4d, 0x53, (i) => {
    if (b[i + 2] === 0x43 && b[i + 3] === 0x46 && u32(b, i + 4) === 0 && u32(b, i + 12) === 0 && b[i + 24] === 3 && b[i + 25] === 1 && u32(b, i + 8) <= n - i && u32(b, i + 8) >= 44) {
      add({ kind: 'offset', type: 'Microsoft Cabinet archive (CAB)', offset: i, length: u32(b, i + 8), how: `"MSCF" header at ${hx(i)}, version 1.3, size field fits` });
    }
    return 1;
  });
  find(0x7f, 0x45, (i) => {
    if (b[i + 2] !== 0x4c || b[i + 3] !== 0x46) return 1;
    const sub = b.subarray(i);
    const e = parseElf(sub, 0);
    if (e && ELF_MACHINES[e.machine] && e.machine !== 0 && e.type >= 1 && e.type <= 4 && (e.phnum || e.shnum)) {
      add({ kind: 'offset', type: classifyElf(sub, e).type, offset: i, length: Math.min(e.end, n - i), how: `ELF header at ${hx(i)}, e_machine ${e.machine}` });
      return 4;
    }
    return 1;
  });
  const machoContainer = res.id === 'macho_fat' || (res.id === 'macho' && / fileset /.test(res.type));
  if (!machoContainer) for (const [first, second] of [[0xcf, 0xfa], [0xce, 0xfa], [0xfe, 0xed]]) {
    find(first, second, (i) => {
      const m = u32be(b, i);
      if (m !== 0xcffaedfe && m !== 0xcefaedfe && m !== 0xfeedface && m !== 0xfeedfacf) return 1;
      const sub = b.subarray(i);
      const mo = parseMachO(sub, 0);
      if (mo && MACHO_CPU[mo.cpu] && mo.ncmds > 0) {
        add({ kind: 'offset', type: `Mach-O ${mo.is64 ? '64-bit' : '32-bit'} ${MACHO_FT[mo.ft]} (${MACHO_CPU[mo.cpu]})`, offset: i, length: Math.min(mo.end, n - i), how: `Mach-O magic ${hx(m)} at ${hx(i)}, ${mo.ncmds} load commands` });
        return 4;
      }
      return 1;
    });
  }
  find(0x25, 0x50, (i) => {
    if (hasAscii(b, '%PDF-', i) && /^%PDF-\d\.\d/.test(ascii(b, i, 8)) && !(res.id === 'pdf' && i === (res.startOffset || 0))) {
      add({ kind: 'offset', type: `PDF document (version ${ascii(b, i + 5, 3)})`, offset: i, how: `"%PDF-" header at ${hx(i)}` });
      return 5;
    }
    return 1;
  });
  find(0xd0, 0xcf, (i) => {
    if (startsWith(b, SIG_OLE, i) && u16(b, i + 0x1c) === 0xfffe && (u16(b, i + 0x1e) === 9 || u16(b, i + 0x1e) === 12)) {
      const sub = b.subarray(i);
      add({ kind: 'offset', type: classifyOle(sub).type, offset: i, how: `OLE2 compound file header at ${hx(i)}` });
      return 8;
    }
    return 1;
  });
  if (res.container !== 'zip') {
    let zipDone = false;
    find(0x50, 0x4b, (i) => {
      if (zipDone) return 1;
      if ( b[i + 2] === 3 && b[i + 3] === 4 && isZipLocal(b, i)) {
        zipDone = true;
        const nm = decodeName(b.subarray(i + 30, i + 30 + u16(b, i + 26)));
        add({ kind: 'offset', type: 'ZIP local file header', offset: i, how: `valid ZIP local file header at ${hx(i)} (first entry "${nm}")` });
        return 4;
      }
      return 1;
    });
  }
  find(0x37, 0x7a, (i) => {
    if (startsWith(b, SIG_7Z, i) && b[i + 6] === 0 && crc32(b, i + 12, i + 32) === u32(b, i + 8)) {
      add({ kind: 'offset', type: '7-Zip archive', offset: i, length: Math.min(32 + u64(b, i + 12) + u64(b, i + 20), n - i), how: `7z signature at ${hx(i)}, start header CRC verified` });
      return 6;
    }
    return 1;
  });
  find(0x52, 0x61, (i) => {
    if (hasAscii(b, 'Rar!\x1a\x07', i) && rarHeaderOk(b, i)) {
      add({ kind: 'offset', type: `RAR archive (version ${b[i + 6] ? 5 : 4})`, offset: i, how: `RAR signature at ${hx(i)}` });
      return 7;
    }
    return 1;
  });
  runPairScan(b, table, handlers);
}

const STRONG_PREFIXES = ['89504e470d0a1a0a', '474946383961', '474946383761', '255044462d', '504b0304', '377abcaf271c', '526172211a07', '7f454c46', 'd0cf11e0a1b11ae1', 'ffd8ffe0', 'ffd8ffe1', 'ffd8ffdb', '4f67675300', '664c614300', '1f8b08', 'fd377a585a00', '28b52ffd', '4d534346', '53514c69746520666f726d61742033', '49545346', '7b5c727466', '4d5a', '494433', '52494646'].map(bytesOf);

function findOffsetFormat(b, from, to) {
  let best = null;
  for (const sig of STRONG_PREFIXES) {
    let i = indexOfBytes(b, sig, from, to + sig.length);
    let guard = 0;
    while (i >= 0 && guard++ < 64 && (!best || i < best.offset)) {
      const r = detect(b.subarray(i), false);
      if (r && r.confidence !== 'medium') { best = { offset: i, res: r }; break; }
      i = indexOfBytes(b, sig, i + 1, to + sig.length);
    }
  }
  return best;
}

function secondaryFindings(b, res, deep = true) {
  const n = b.length;
  const out = [];
  const seen = new Set();
  const add = (f) => {
    if (seen.has(f.offset)) return;
    seen.add(f.offset);
    out.push(f);
  };
  if (!n || res.id === 'empty') return out;
  // 1. trailing data after the format's own end
  const { end, basis } = computeEnd(b, res);
  if (end > n) (res.warnings = res.warnings || []).push(`the ${res.type} claims ${end} bytes but the file has ${n}; it looks truncated`);
  else if (end > 0 && end < n) {
    const tail = b.subarray(end);
    if (!isAllZero(b, end, n)) {
      const t = identifyTail(tail);
      const overlay = PE_IDS.has(res.id);
      add({ kind: 'trailing', type: t ? t.type : 'Unidentified data', offset: end, length: n - end, how: `${n - end} bytes after the ${overlay ? 'PE image (overlay)' : 'end of the format'} at ${hx(end)} (${basis})`, id: t ? t.id : undefined });
    }
  }
  // 2. ZIP structure ending the file while the primary is something else
  if (res.container !== 'zip' && !NO_SCAN_IDS.has(res.id)) {
    const z = findZipEocd(b);
    if (z && z.total > 0) {
      const lho = u32(b, z.cdStart + 42) + z.delta;
      if (lho > 0 && lho < n && isZipLocal(b, lho)) {
        const zr = classifyZip(b, lho);
        const how = `ZIP end of central directory at ${hx(z.eocd)} with ${z.total} entries, first local header at ${hx(lho)}`;
        const existing = out.find((f) => f.offset === lho);
        if (existing) { existing.type = zr.type; existing.how += `; ${how}`; }
        else add({ kind: end && lho >= end ? 'trailing' : 'polyglot', type: zr.type, offset: lho, length: z.end - lho, how });
      }
    }
  }
  // 3. PDF header within the first 1024 bytes of another format
  if (res.id !== 'pdf' && !res.textual) {
    const p = indexOfAscii(b, '%PDF-', 1, Math.min(n, 1024 + 5));
    if (p > 0 && /^%PDF-\d\.\d/.test(ascii(b, p, 8))) add({ kind: 'polyglot', type: `PDF document (version ${ascii(b, p + 5, 3)})`, offset: p, how: `"%PDF-" header at ${hx(p)}, inside the 1024-byte window PDF readers accept` });
  }
  // 4. GIF / JavaScript and markup hidden in images
  if (res.id === 'gif' && b[6] === 0x2f && b[7] === 0x2a && indexOfAscii(b, '*/', 8) > 0) add({ kind: 'polyglot', type: 'JavaScript', offset: 0, how: 'GIF width bytes are "/*", opening a JavaScript comment closed later by "*/"' });
  if (res.family === 'image' && !res.textual) {
    const win = b.subarray(0, Math.min(n, 65536));
    for (const [needle, type] of [['<?php', 'PHP code'], ['<script', 'HTML script markup'], ['<html', 'HTML markup'], ['<iframe', 'HTML markup'], ['<%@', 'Server page code'], ['eval(', 'Script code']]) {
      const lower = indexOfAscii(win, needle);
      const upper = indexOfAscii(win, needle.toUpperCase());
      const at = lower >= 0 ? lower : upper;
      if (at >= 0) { add({ kind: 'polyglot', type, offset: at, how: `"${needle}" inside the image data at ${hx(at)}` }); break; }
    }
  }
  // 5. embedded executables, archives and documents
  if (deep && !NO_SCAN_IDS.has(res.id) && res.family !== 'disk' && !(res.container && res.container !== 'ole') && !res.textual) scanEmbedded(b, res, add);
  // tie the PE overlay that starts with a ZIP / 7z / RAR to self-extraction
  out.sort((a, c) => a.offset - c.offset);
  return out;
}

// ---------------------------------------------------------------------------
// Extension checks
// ---------------------------------------------------------------------------
const KNOWN_EXTS = new Set(Object.values(TYPES).flatMap((t) => t.extensions).filter(Boolean));
const TEXT_EXTS = new Set([
  'txt', 'text', 'log', 'md', 'markdown', 'rst', 'csv', 'tsv', 'json', 'jsonl', 'ndjson', 'xml', 'yaml', 'yml', 'toml', 'ini', 'cfg', 'conf', 'config', 'properties', 'env', 'nfo', 'diz', 'readme', 'license',
  'c', 'h', 'cpp', 'cc', 'cxx', 'hpp', 'hh', 'hxx', 'cs', 'java', 'kt', 'kts', 'go', 'rs', 'swift', 'm', 'mm', 'py', 'pyw', 'pyi', 'rb', 'pl', 'pm', 'php', 'js', 'mjs', 'cjs', 'ts', 'tsx', 'jsx', 'vue', 'svelte',
  'sh', 'bash', 'zsh', 'fish', 'ps1', 'psm1', 'psd1', 'bat', 'cmd', 'vbs', 'vba', 'bas', 'lua', 'sql', 'html', 'htm', 'xhtml', 'css', 'scss', 'less', 'svg', 'tex', 'bib', 'diff', 'patch', 'srt', 'vtt',
  'ics', 'vcf', 'asc', 'pem', 'crt', 'cer', 'key', 'pub', 'csr', 'gitignore', 'gitattributes', 'editorconfig', 'dockerfile', 'makefile', 'mk', 'cmake', 'gradle', 'lock', 'plist', 'strings', 'inf', 'reg',
  'url', 'desktop', 'yar', 'yara', 'rule', 'rules', 'r', 'scala', 'dart', 'erl', 'ex', 'exs', 'hs', 'clj', 'groovy', 'jl', 'f90', 'asm', 's', 'awk', 'tcl', 'xsd', 'xsl', 'xslt', 'wsdl', 'resx', 'csproj',
  'vbproj', 'vcxproj', 'sln', 'props', 'targets', 'manifest', 'map', 'po', 'pot', 'am', 'in', 'ac', 'm4', 'spec', 'service', 'socket', 'timer', 'mount', 'rc', 'def', 'idl', 'proto', 'graphql', 'gql', 'hcl', 'tf',
  'tfvars', 'nix', 'cabal', 'el', 'vim', 'lisp', 'scm', 'ml', 'mli', 'fs', 'fsx', 'v', 'sv', 'vhd', 'vhdl', 'ino', 'pde', 'gemspec', 'podspec', 'rake', 'gyp', 'gypi', 'bzl', 'bazel', 'sbt', 'cfm', 'jsp', 'asp', 'aspx',
  'ashx', 'cshtml', 'razor', 'erb', 'ejs', 'hbs', 'mustache', 'twig', 'jinja', 'j2', 'tmpl', 'tpl', 'npmrc', 'htaccess', 'cnf', 'mf', 'sf', 'policy', 'xaml', 'storyboard', 'xib', 'entitlements', 'pbxproj', 'xcconfig',
  'modulemap', 'tsv', 'dat', 'out', 'err', 'eml', 'mbox', 'hex', 'ihex', 'srec', 's19', 'b64', 'base64', 'iqy', 'slk', 'scf', 'sct', 'wsf', 'wsc', 'hta', 'jse', 'vbe', 'php3', 'php4', 'php5', 'phtml', 'inc',
]);
for (const t of Object.values(TYPES)) if (t.family === 'script' || t.family === 'text' || /^text\//.test(t.mime)) t.extensions.forEach((e) => e && TEXT_EXTS.add(e));
const LOOKS_SAFE_EXTS = new Set();
for (const t of Object.values(TYPES)) {
  if (['document', 'image', 'audio', 'video', 'archive'].includes(t.family) && !['html', 'svg', 'xml', 'hta', 'mhtml', 'eml', 'rtf'].includes(t.id)) t.extensions.forEach((e) => e && LOOKS_SAFE_EXTS.add(e));
}
['txt', 'csv', 'log', 'json', 'xml', 'md', 'rtf', 'html', 'htm', 'svg', 'eml'].forEach((e) => LOOKS_SAFE_EXTS.add(e));
['exe', 'dll', 'scr', 'com', 'pif', 'cpl', 'sys', 'js', 'jse', 'vbs', 'vbe', 'wsf', 'hta', 'lnk', 'bat', 'cmd', 'ps1', 'msi', 'jar', 'apk', 'ipa', 'appx', 'msix', 'reg', 'url', 'bin', 'dat', 'tmp', 'raw', 'data', 'out', 'rom', 'efi', 'fd', 'fv'].forEach((e) => LOOKS_SAFE_EXTS.delete(e));

function extensionChecks(res, fileName) {
  const name = String(fileName || '');
  const base = name.split(/[\\/]/).pop();
  const m = base.match(/\.([A-Za-z0-9_+-]{1,24})$/);
  const ext = m ? m[1].toLowerCase() : '';
  res.extension = ext;
  res.mismatch = null;
  const known = (res.extensions || []).filter(Boolean);
  const execLike = res.family === 'executable' || res.family === 'script' || res.family === 'shortcut';
  if (ext && res.id !== 'empty' && res.family !== 'unknown' && known.length && !known.includes(ext)) {
    let severity = null;
    if (res.textual && !execLike) {
      if (!TEXT_EXTS.has(ext) && KNOWN_EXTS.has(ext)) severity = 'low';
    } else if (execLike) {
      severity = LOOKS_SAFE_EXTS.has(ext) ? 'high' : (res.textual && TEXT_EXTS.has(ext) && !LOOKS_SAFE_EXTS.has(ext) ? null : 'low');
      if (res.textual && ['py', 'rb', 'pl', 'sh', 'js', 'ts', 'lua', 'php'].includes(ext) && !LOOKS_SAFE_EXTS.has(ext)) severity = 'low';
    } else if (KNOWN_EXTS.has(ext)) severity = 'low';
    if (severity) {
      res.mismatch = {
        severity,
        title: `File name says .${ext}, content is ${res.type}`,
        detail: severity === 'high'
          ? `An executable, script or shortcut named like a ${LOOKS_SAFE_EXTS.has(ext) ? 'document, image, media file or archive' : 'harmless file'} is a common disguise. Usual extensions for this content: ${known.map((e) => `.${e}`).join(', ')}.`
          : `Usual extensions for this content: ${known.map((e) => `.${e}`).join(', ')}.`,
      };
    }
  }
  const dbl = base.match(/\.(pdf|docx?|docm|xlsx?|xlsm|pptx?|odt|ods|rtf|txt|csv|jpe?g|png|gif|bmp|tiff?|zip|rar|7z|mp[34]|avi|mov|wav|html?)[\s_.]*\.(exe|scr|com|pif|bat|cmd|js|jse|vbs|vbe|wsf|wsh|hta|lnk|ps1|msi|jar|dll|cpl|reg|iso|img|vhdx?|one|chm|url|scf|sh|app|appx|msix|library-ms)$/i);
  if (dbl) res.doubleExtension = { severity: 'high', title: `Double extension: .${dbl[1]}.${dbl[2]}`, detail: `The visible .${dbl[1]} hides the real .${dbl[2]} extension.` };
  if (/[‪-‮⁦-⁩‎‏؜]/.test(base)) {
    const cps = [...base].filter((c) => /[‪-‮⁦-⁩‎‏؜]/.test(c)).map((c) => `U+${c.codePointAt(0).toString(16).toUpperCase().padStart(4, '0')}`);
    res.bidiName = { severity: 'high', title: 'File name contains text direction control characters', detail: `${[...new Set(cps)].join(', ')} reorder how the name is displayed and can disguise the real extension (.${ext || 'none'}).` };
  }
}

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------
function identifyCore(b, fileName) {
  const n = b.length;
  let res = null;
  if (!n) res = hit('empty', { how: 'zero-length file', confidence: 'low' });
  if (!res) res = detect(b, true);
  if (!res) {
    const off = indexOfAscii(b, '%PDF-', 1, Math.min(n, 1024 + 5));
    if (off > 0 && /^%PDF-\d\.\d/.test(ascii(b, off, 8))) { res = classifyPdf(b, off, true); res.startOffset = off; }
  }
  if (!res) {
    const t = looksLikeText(b);
    if (t) res = classifyText(t, fileName);
  }
  if (!res) {
    const z = findZipEocd(b);
    if (z && z.total > 0) {
      const lho = u32(b, z.cdStart + 42) + z.delta;
      if (lho > 0 && lho < n && isZipLocal(b, lho)) {
        if (z.delta === 0 && z.cdStart < lho) {
          res = classifyZip(b, lho, 'central directory placed before the entries; ');
          res.detail = `central directory first (optimised layout); ${res.detail}`;
        } else {
          res = classifyZip(b, lho, `${lho} bytes of other data precede the ZIP; `);
          if (res.id === 'zip') { const t = TYPES.zip_sfx; res = { ...res, id: t.id, type: t.type, extensions: t.extensions.slice() }; }
          res.startOffset = lho;
          res.detail = `${lho} bytes precede the archive; ${res.detail}`;
        }
      }
    }
  }
  if (!res) {
    const f = findOffsetFormat(b, 1, Math.min(n, 65536));
    if (f && f.offset < 4096) {
      res = { ...f.res, startOffset: f.offset, confidence: 'medium' };
      res.type = `${f.res.type} at offset ${f.offset}`;
      res.how = `${f.res.how} (found at ${hx(f.offset)})`;
      res.detail = [`${f.offset} bytes of unrecognised data precede it`, f.res.detail].filter(Boolean).join('; ');
    }
  }
  if (!res) {
    res = hit('unknown', { how: 'no known signature, not text', detail: 'no known signature; see entropy and strings' });
  }
  if (!res.confidence) res.confidence = res.family === 'unknown' ? 'low' : res.textual ? 'medium' : 'high';
  // compressed TAR by name (bzip2 / xz / lzip / lz4 / LZMA carry no inner metadata here)
  if (['bzip2', 'xz', 'lzip', 'lz4', 'lzma', 'compress_z'].includes(res.id) && /\.(tar\.(bz2|bz|xz|lz|lz4|lzma|z)|tbz2?|txz|tlz|taz|tz)$/i.test(String(fileName))) {
    res.type = `${res.type.replace(/ compressed data$/, '').replace(/ frame$/, '')}-compressed TAR archive (by file name)`;
  }
  res.secondary = secondaryFindings(b, res, true);
  if (res.id === 'pe' || res.id === 'pe_dll' || res.id === 'pe_dotnet') {
    const ov = res.secondary.find((f) => f.kind === 'trailing');
    if (ov && /ZIP|7-Zip|RAR|Cabinet|installer payload/i.test(ov.type)) res.detail = [res.detail, `overlay holds ${ov.type} (self-extracting archive / installer)`].filter(Boolean).join('; ');
  }
  extensionChecks(res, fileName);
  delete res.end;
  if (res.warnings && !res.warnings.length) delete res.warnings;
  return res;
}

export function identifyFile(bytes, fileName = '') {
  let b;
  try {
    b = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes || []);
  } catch {
    b = new Uint8Array(0);
  }
  try {
    return identifyCore(b, fileName);
  } catch (e) {
    const res = hit('unknown', { how: 'identification failed', detail: '', confidence: 'low', warnings: [`internal error while identifying: ${e && e.message ? e.message : String(e)}`] });
    res.secondary = [];
    try { extensionChecks(res, fileName); } catch { res.extension = ''; res.mismatch = null; }
    return res;
  }
}

export function identifyFileReport(input, fileName = '') {
  let bytes;
  try { bytes = toBytes(input); } catch (e) { return `Error: could not decode input bytes: ${e.message}`; }
  if (!bytes || !bytes.length) return 'Error: no input bytes supplied (give hex, base64 or a base64 data URL).';
  const r = identifyFile(bytes, typeof fileName === 'string' ? fileName : '');
  const L = [];
  const row = (k, v) => { if (v !== undefined && v !== null && v !== '') L.push(`${(k + ':').padEnd(14)}${v}`); };
  L.push('File Type Identification');
  L.push('='.repeat(60));
  row('Type', r.type);
  row('Family', r.family);
  row('MIME', r.mime);
  row('Extensions', (r.extensions || []).filter(Boolean).map((e) => `.${e}`).join(' ') || '(none)');
  row('Confidence', r.confidence);
  row('Recognised by', r.how);
  row('Detail', r.detail);
  row('Size', `${bytes.length} bytes`);
  row('Container', r.container);
  row('Language', r.language);
  row('Encoding', r.textEncoding);
  if (r.inner) row('Contains', r.inner);
  if (r.originalName) row('Original name', r.originalName);
  if (r.macros) row('Macros', 'yes');
  if (r.dotnet) row('.NET', 'yes (CLR runtime header present)');
  if (fileName) {
    L.push('');
    L.push('File name');
    L.push('-'.repeat(60));
    row('Name', fileName);
    row('Extension', r.extension ? `.${r.extension}` : '(none)');
    for (const w of [r.mismatch, r.doubleExtension, r.bidiName].filter(Boolean)) L.push(`[${w.severity.toUpperCase()}] ${w.title} - ${w.detail}`);
    if (!r.mismatch && !r.doubleExtension && !r.bidiName) L.push('Extension is consistent with the content.');
  }
  if (r.secondary && r.secondary.length) {
    L.push('');
    L.push(`Secondary findings (${r.secondary.length})`);
    L.push('-'.repeat(60));
    for (const f of r.secondary) L.push(`[${f.kind}] ${f.type} at ${hx(f.offset)}${f.length ? `, ${f.length} bytes` : ''} - ${f.how}`);
  }
  if (r.entries && r.entries.length) {
    L.push('');
    L.push(`Entries (${r.entries.length})`);
    L.push('-'.repeat(60));
    for (const e of r.entries) L.push(`  ${e}`);
  }
  if (r.riskyEntries && r.riskyEntries.length) {
    L.push('');
    L.push(`Executable, script or shortcut entries (${r.riskyEntries.length})`);
    L.push('-'.repeat(60));
    for (const e of r.riskyEntries) L.push(`  ${e}`);
  }
  if (r.warnings && r.warnings.length) {
    L.push('');
    L.push('Warnings');
    L.push('-'.repeat(60));
    for (const w of r.warnings) L.push(`  ${w}`);
  }
  return L.join('\n');
}

export const OPS = [
  { id: 'identify_file', name: 'Identify File Type', category: 'utility', func: identifyFileReport, params: [] },
];

export default identifyFile;
