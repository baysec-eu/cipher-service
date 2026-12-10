/**
 * API hash resolution - browser and Node safe, pure JS.
 *
 * Shellcode and loaders often avoid import tables: they walk the PEB, hash
 * every export name of every loaded module and compare it to a 32-bit
 * constant compiled into the code. This module precomputes a set of well-known
 * name-hash algorithms over every export name of the Baysec WinAPI export
 * dataset, scans a file for those constants at every byte offset and decides,
 * per algorithm, whether the matches are statistically significant.
 *
 * Structured entry point: resolveApiHashes(bytes) -> Promise<result>.
 * Hash tables are built lazily on first use (getHashTables()) and cached.
 * Report functions take the catalogue's single string input and return a
 * multi-line string; they never throw.
 *
 * Statistics. A value drawn at random hits a table of N distinct hashes with
 * probability N / 2^32. For a scan of S offsets the expected number of
 * distinct random hits is lambda = S * N / 2^32 (S over-counts distinct values
 * in real files, so lambda is conservative). Each table is also built twice
 * more from decoy names (every name reversed, and every name rotated by one
 * character): decoy hits measure how often this particular file hits a table
 * of the same algorithm and the same name-length distribution by chance, which
 * matters for algorithms whose output is not uniform (Adler-32 on short names
 * concentrates in a small part of the 32-bit space). The effective lambda is
 * max(theory, mean decoy hits) when the decoys hit more than once in total.
 * Two tests are run per algorithm: a global Poisson tail on the number of
 * distinct values hit, and a scan statistic (most distinct values inside any
 * window of 64, 512, 4096 and 32768 bytes, Poisson tail times the number of
 * windows times k+1). The smallest p-value is multiplied by the number of
 * tests and by the number of algorithms (Bonferroni), giving a raw score
 * -log10(adjusted p). The same statistic is computed for both decoy tables of
 * the algorithm and the larger decoy score is subtracted (empirical null: if
 * decoys reach score X on this file by chance, real names must beat X). An
 * algorithm is reported
 * as significant when -log10(adjusted p) >= SCORE_THRESHOLD and at least
 * MIN_DISTINCT distinct functions resolve with it.
 */

import { toBytes } from './binUtils.js';
import { parsePE } from './peParser.js';

export const SCORE_THRESHOLD = 6;
export const MIN_DISTINCT = 3;
export const WINDOW_SIZES = [64, 512, 4096, 32768];
export const CLUSTER_GAP = 512;
export const MODULE_NEAR = 4096;
export const ATTACK_ID = 'T1027.007';
export const FINDING_TEXT = 'API hashing - resolves functions by hash instead of name';

// Functions a resolver typically looks up first. Used for the plausibility note.
const CORE_NAMES = new Set([
  'LoadLibraryA', 'LoadLibraryW', 'LoadLibraryExA', 'LoadLibraryExW', 'GetProcAddress',
  'GetModuleHandleA', 'GetModuleHandleW', 'VirtualAlloc', 'VirtualAllocEx', 'VirtualProtect',
  'VirtualFree', 'CreateThread', 'CreateRemoteThread', 'WriteProcessMemory', 'ExitProcess',
  'ExitThread', 'WinExec', 'CreateProcessA', 'CreateProcessW', 'LdrLoadDll',
  'LdrGetProcedureAddress', 'NtAllocateVirtualMemory', 'NtProtectVirtualMemory',
  'NtCreateThreadEx', 'NtWriteVirtualMemory', 'RtlMoveMemory', 'WSAStartup', 'WSASocketA',
  'connect', 'InternetOpenA', 'InternetOpenUrlA', 'HttpSendRequestA', 'WaitForSingleObject'
]);

// Modules commonly walked in the PEB that must have module hashes even if the
// export dataset lacks them.
const EXTRA_MODULES = [
  'kernel32.dll', 'kernelbase.dll', 'ntdll.dll', 'user32.dll', 'advapi32.dll', 'ws2_32.dll',
  'wininet.dll', 'winhttp.dll', 'shell32.dll', 'ole32.dll', 'msvcrt.dll', 'urlmon.dll',
  'crypt32.dll', 'bcrypt.dll', 'amsi.dll', 'dbghelp.dll', 'shlwapi.dll', 'iphlpapi.dll'
];

// ---------------------------------------------------------------------------
// hash primitives: (buf: Uint8Array, len: number) -> uint32
// ---------------------------------------------------------------------------
const rotr = (x, n) => ((x >>> n) | (x << (32 - n))) >>> 0;
const rotl = (x, n) => ((x << n) | (x >>> (32 - n))) >>> 0;

function ror13(b, n) { let h = 0; for (let i = 0; i < n; i++) h = (rotr(h, 13) + b[i]) >>> 0; return h; }
function rol5Add(b, n) { let h = 0; for (let i = 0; i < n; i++) h = (rotl(h, 5) + b[i]) >>> 0; return h; }
function rol7Xor(b, n) { let h = 0; for (let i = 0; i < n; i++) h = (rotl(h, 7) ^ b[i]) >>> 0; return h; }
function rol3Xor(b, n) { let h = 0; for (let i = 0; i < n; i++) h = (rotl(h, 3) ^ b[i]) >>> 0; return h; }

function makeCrcTable(poly) {
  const t = new Uint32Array(256);
  for (let i = 0; i < 256; i++) {
    let c = i;
    for (let k = 0; k < 8; k++) c = (c & 1) ? ((c >>> 1) ^ poly) : (c >>> 1);
    t[i] = c >>> 0;
  }
  return t;
}
const CRC32_T = makeCrcTable(0xEDB88320);
const CRC32C_T = makeCrcTable(0x82F63B78);
function crcWith(t, b, n) { let c = 0xFFFFFFFF; for (let i = 0; i < n; i++) c = t[(c ^ b[i]) & 0xff] ^ (c >>> 8); return (c ^ 0xFFFFFFFF) >>> 0; }
function crc32(b, n) { return crcWith(CRC32_T, b, n); }
function crc32Raw(b, n) { return (~crcWith(CRC32_T, b, n)) >>> 0; }
function crc32c(b, n) { return crcWith(CRC32C_T, b, n); }
function crc32cRaw(b, n) { return (~crcWith(CRC32C_T, b, n)) >>> 0; }

function djb2(b, n) { let h = 5381; for (let i = 0; i < n; i++) h = (Math.imul(h, 33) + b[i]) >>> 0; return h; }
function djb2Xor(b, n) { let h = 5381; for (let i = 0; i < n; i++) h = (Math.imul(h, 33) ^ b[i]) >>> 0; return h; }
function sdbm(b, n) { let h = 0; for (let i = 0; i < n; i++) h = (b[i] + (h << 6) + (h << 16) - h) >>> 0; return h; }
function fnv1(b, n) { let h = 0x811C9DC5; for (let i = 0; i < n; i++) { h = Math.imul(h, 0x01000193); h = (h ^ b[i]) >>> 0; } return h >>> 0; }
function fnv1a(b, n) { let h = 0x811C9DC5; for (let i = 0; i < n; i++) { h ^= b[i]; h = Math.imul(h, 0x01000193); } return h >>> 0; }
function adler32(b, n) { let a = 1, s = 0; for (let i = 0; i < n; i++) { a = (a + b[i]) % 65521; s = (s + a) % 65521; } return ((s << 16) | a) >>> 0; }
function jenkinsOaat(b, n) {
  let h = 0;
  for (let i = 0; i < n; i++) { h = (h + b[i]) >>> 0; h = (h + (h << 10)) >>> 0; h = (h ^ (h >>> 6)) >>> 0; }
  h = (h + (h << 3)) >>> 0; h = (h ^ (h >>> 11)) >>> 0; h = (h + (h << 15)) >>> 0;
  return h;
}
function murmur2(b, n) {
  const m = 0x5bd1e995;
  let h = (0 ^ n) >>> 0;
  let i = 0;
  for (; i + 4 <= n; i += 4) {
    let k = b[i] | (b[i + 1] << 8) | (b[i + 2] << 16) | (b[i + 3] << 24);
    k = Math.imul(k, m); k ^= k >>> 24; k = Math.imul(k, m);
    h = Math.imul(h, m); h ^= k;
  }
  const r = n & 3;
  if (r === 3) h ^= b[i + 2] << 16;
  if (r >= 2) h ^= b[i + 1] << 8;
  if (r >= 1) { h ^= b[i]; h = Math.imul(h, m); }
  h ^= h >>> 13; h = Math.imul(h, m); h ^= h >>> 15;
  return h >>> 0;
}
function murmur3(b, n) {
  const c1 = 0xcc9e2d51, c2 = 0x1b873593;
  let h = 0, i = 0;
  for (; i + 4 <= n; i += 4) {
    let k = b[i] | (b[i + 1] << 8) | (b[i + 2] << 16) | (b[i + 3] << 24);
    k = Math.imul(k, c1); k = (k << 15) | (k >>> 17); k = Math.imul(k, c2);
    h ^= k; h = (h << 13) | (h >>> 19); h = (Math.imul(h, 5) + 0xe6546b64) | 0;
  }
  let k = 0;
  const r = n & 3;
  if (r === 3) k ^= b[i + 2] << 16;
  if (r >= 2) k ^= b[i + 1] << 8;
  if (r >= 1) { k ^= b[i]; k = Math.imul(k, c1); k = (k << 15) | (k >>> 17); k = Math.imul(k, c2); h ^= k; }
  h ^= n;
  h ^= h >>> 16; h = Math.imul(h, 0x85ebca6b); h ^= h >>> 13; h = Math.imul(h, 0xc2b2ae35); h ^= h >>> 16;
  return h >>> 0;
}

/** Base hash functions (operate on raw bytes). */
export const PRIMITIVES = {
  ror13: { fn: ror13, label: 'ROR-13 additive', def: 'h = 0; for each byte c: h = ror32(h, 13) + c' },
  rol5_add: { fn: rol5Add, label: 'ROL-5 additive', def: 'h = 0; for each byte c: h = rol32(h, 5) + c' },
  rol7_xor: { fn: rol7Xor, label: 'ROL-7 XOR', def: 'h = 0; for each byte c: h = rol32(h, 7) ^ c' },
  rol3_xor: { fn: rol3Xor, label: 'ROL-3 XOR', def: 'h = 0; for each byte c: h = rol32(h, 3) ^ c' },
  crc32: { fn: crc32, label: 'CRC-32', def: 'CRC-32 (reflected poly 0xEDB88320, init 0xFFFFFFFF, final xor 0xFFFFFFFF)' },
  crc32_raw: { fn: crc32Raw, label: 'CRC-32 without final inversion', def: 'CRC-32 register value without the final xor (~CRC-32)' },
  crc32c: { fn: crc32c, label: 'CRC-32C', def: 'CRC-32C Castagnoli (reflected poly 0x82F63B78, init and final xor 0xFFFFFFFF)' },
  crc32c_raw: { fn: crc32cRaw, label: 'CRC-32C without final inversion', def: 'CRC-32C register value without the final xor' },
  djb2: { fn: djb2, label: 'DJB2', def: 'h = 5381; for each byte c: h = h * 33 + c' },
  djb2_xor: { fn: djb2Xor, label: 'DJB2 XOR', def: 'h = 5381; for each byte c: h = (h * 33) ^ c' },
  sdbm: { fn: sdbm, label: 'SDBM', def: 'h = 0; for each byte c: h = c + (h << 6) + (h << 16) - h' },
  fnv1: { fn: fnv1, label: 'FNV-1 32', def: 'h = 0x811C9DC5; for each byte c: h = h * 0x01000193; h ^= c' },
  fnv1a: { fn: fnv1a, label: 'FNV-1a 32', def: 'h = 0x811C9DC5; for each byte c: h ^= c; h = h * 0x01000193' },
  adler32: { fn: adler32, label: 'Adler-32', def: 'Adler-32 (RFC 1950)' },
  jenkins: { fn: jenkinsOaat, label: 'Jenkins one-at-a-time', def: 'Jenkins one-at-a-time hash' },
  murmur2: { fn: murmur2, label: 'MurmurHash2 32 (seed 0)', def: 'MurmurHash2 32-bit, seed 0' },
  murmur3: { fn: murmur3, label: 'MurmurHash3 x86_32 (seed 0)', def: 'MurmurHash3 x86_32, seed 0' }
};

/** Hash a JS string or byte array with a primitive. */
export function hashBytes(primitiveId, bytes) {
  const p = PRIMITIVES[primitiveId];
  if (!p) throw new Error('Unknown hash primitive ' + primitiveId);
  const b = bytes instanceof Uint8Array ? bytes : Uint8Array.from(bytes);
  return p.fn(b, b.length);
}

// Function-name algorithms (one table each). `xf` = case transform of the
// name, `nul` = hash includes the terminating zero byte, `block` = combined
// module + function ROR-13 of the common block_api shellcode stub.
export const ALGORITHMS = [
  { id: 'ror13', prim: 'ror13', xf: 'none', label: 'ROR-13 of function name' },
  { id: 'ror13_null', prim: 'ror13', xf: 'none', nul: true, label: 'ROR-13 of function name including terminating zero' },
  { id: 'ror13_module', prim: 'ror13', xf: 'none', block: true, label: 'ROR-13 module + function (block_api stub: UTF-16 uppercase module name with zero + function name with zero)' },
  { id: 'rol5_add', prim: 'rol5_add', xf: 'none', label: 'ROL-5 additive of function name' },
  { id: 'rol7_xor', prim: 'rol7_xor', xf: 'none', label: 'ROL-7 XOR of function name' },
  { id: 'rol3_xor', prim: 'rol3_xor', xf: 'none', label: 'ROL-3 XOR of function name' },
  { id: 'crc32', prim: 'crc32', xf: 'none', label: 'CRC-32 of function name' },
  { id: 'crc32_lower', prim: 'crc32', xf: 'lower', label: 'CRC-32 of lowercased function name' },
  { id: 'crc32_upper', prim: 'crc32', xf: 'upper', label: 'CRC-32 of uppercased function name' },
  { id: 'crc32_raw', prim: 'crc32_raw', xf: 'none', label: 'CRC-32 without final inversion of function name' },
  { id: 'crc32c', prim: 'crc32c', xf: 'none', label: 'CRC-32C of function name' },
  { id: 'crc32c_lower', prim: 'crc32c', xf: 'lower', label: 'CRC-32C of lowercased function name' },
  { id: 'crc32c_upper', prim: 'crc32c', xf: 'upper', label: 'CRC-32C of uppercased function name' },
  { id: 'crc32c_raw', prim: 'crc32c_raw', xf: 'none', label: 'CRC-32C without final inversion of function name' },
  { id: 'djb2', prim: 'djb2', xf: 'none', label: 'DJB2 of function name' },
  { id: 'djb2_lower', prim: 'djb2', xf: 'lower', label: 'DJB2 of lowercased function name' },
  { id: 'djb2_upper', prim: 'djb2', xf: 'upper', label: 'DJB2 of uppercased function name' },
  { id: 'djb2_xor', prim: 'djb2_xor', xf: 'none', label: 'DJB2 XOR of function name' },
  { id: 'sdbm', prim: 'sdbm', xf: 'none', label: 'SDBM of function name' },
  { id: 'fnv1', prim: 'fnv1', xf: 'none', label: 'FNV-1 32 of function name' },
  { id: 'fnv1a', prim: 'fnv1a', xf: 'none', label: 'FNV-1a 32 of function name' },
  { id: 'fnv1a_lower', prim: 'fnv1a', xf: 'lower', label: 'FNV-1a 32 of lowercased function name' },
  { id: 'adler32', prim: 'adler32', xf: 'none', label: 'Adler-32 of function name' },
  { id: 'jenkins', prim: 'jenkins', xf: 'none', label: 'Jenkins one-at-a-time of function name' },
  { id: 'murmur2', prim: 'murmur2', xf: 'none', label: 'MurmurHash2 32 (seed 0) of function name' },
  { id: 'murmur3', prim: 'murmur3', xf: 'none', label: 'MurmurHash3 x86_32 (seed 0) of function name' }
];
const ALG_INDEX = new Map(ALGORITHMS.map((a, i) => [a.id, i]));

// Module-name encodings used when a loader walks the PEB loader list.
export const MODULE_ENCODINGS = [
  { id: 'ascii_lower', label: 'ASCII lowercase' },
  { id: 'ascii_upper', label: 'ASCII uppercase' },
  { id: 'utf16_lower', label: 'UTF-16LE lowercase' },
  { id: 'utf16_upper', label: 'UTF-16LE uppercase' },
  { id: 'utf16_upper_null', label: 'UTF-16LE uppercase including terminating zero (block_api style)' }
];
const MODULE_PRIMS = Object.keys(PRIMITIVES);

// ---------------------------------------------------------------------------
// byte helpers
// ---------------------------------------------------------------------------
function asciiBytes(s, xf, nul) {
  const out = new Uint8Array(s.length + (nul ? 1 : 0));
  for (let i = 0; i < s.length; i++) {
    let c = s.charCodeAt(i) & 0xff;
    if (xf === 'lower' && c >= 0x41 && c <= 0x5a) c += 0x20;
    else if (xf === 'upper' && c >= 0x61 && c <= 0x7a) c -= 0x20;
    out[i] = c;
  }
  return out;
}
function utf16Bytes(s, xf, nul) {
  const n = s.length + (nul ? 1 : 0);
  const out = new Uint8Array(n * 2);
  for (let i = 0; i < s.length; i++) {
    let c = s.charCodeAt(i);
    if (xf === 'lower' && c >= 0x41 && c <= 0x5a) c += 0x20;
    else if (xf === 'upper' && c >= 0x61 && c <= 0x7a) c -= 0x20;
    out[i * 2] = c & 0xff; out[i * 2 + 1] = (c >>> 8) & 0xff;
  }
  return out;
}

/** block_api module hash: ROR-13 over every byte of the UTF-16LE name plus zero terminator, bytes >= 'a' minus 0x20. */
export function blockModuleHash(moduleName) {
  const b = utf16Bytes(moduleName, 'none', true);
  let h = 0;
  for (let i = 0; i < b.length; i++) { let c = b[i]; if (c >= 0x61) c -= 0x20; h = (rotr(h, 13) + c) >>> 0; }
  return h;
}
/** block_api function hash: ROR-13 over the ASCII name plus zero terminator. */
export function blockFunctionHash(name) { const b = asciiBytes(name, 'none', true); return ror13(b, b.length); }
/** Combined block_api hash (module + function, 32-bit). */
export function blockApiHash(moduleName, functionName) {
  return (blockModuleHash(moduleName) + blockFunctionHash(functionName)) >>> 0;
}

/** Hash one function name with one algorithm (moduleName needed for ror13_module). */
export function hashName(algId, name, moduleName) {
  const a = ALGORITHMS[ALG_INDEX.get(algId)];
  if (!a) throw new Error('Unknown algorithm ' + algId);
  if (a.block) return moduleName ? blockApiHash(moduleName, name) : null;
  const b = asciiBytes(name, a.xf, a.nul);
  return PRIMITIVES[a.prim].fn(b, b.length);
}

/** Hash one module name with one primitive and encoding. */
export function hashModule(primId, encodingId, moduleName) {
  if (primId === 'ror13' && encodingId === 'utf16_upper_null') return blockModuleHash(moduleName);
  const fn = PRIMITIVES[primId].fn;
  let b;
  switch (encodingId) {
    case 'ascii_lower': b = asciiBytes(moduleName, 'lower', false); break;
    case 'ascii_upper': b = asciiBytes(moduleName, 'upper', false); break;
    case 'utf16_lower': b = utf16Bytes(moduleName, 'lower', false); break;
    case 'utf16_upper': b = utf16Bytes(moduleName, 'upper', false); break;
    case 'utf16_upper_null': b = utf16Bytes(moduleName, 'upper', true); break;
    default: throw new Error('Unknown module encoding ' + encodingId);
  }
  return fn(b, b.length);
}

// A value with three or more equal bytes is far more common in ordinary data
// than in hash output (random chance ~6e-5); such table values are skipped.
function lowInformation(v) {
  const a = v & 0xff, b = (v >>> 8) & 0xff, c = (v >>> 16) & 0xff, d = v >>> 24;
  const eq = (a === b) + (a === c) + (a === d) + (b === c) + (b === d) + (c === d);
  return eq >= 3; // three equal bytes give 3 equal pairs
}

// ---------------------------------------------------------------------------
// ExportDb provider
// ---------------------------------------------------------------------------
let exportDbProvider = null;
/** Override where export names come from (tests, workers). fn: async () => ExportDb. */
export function setExportDbProvider(fn) { exportDbProvider = fn; tablesPromise = null; }

async function getExportDb() {
  if (exportDbProvider) return exportDbProvider();
  const mod = await import('../winapi/winapiData.js');
  return mod.loadExports();
}

// ---------------------------------------------------------------------------
// table build
// ---------------------------------------------------------------------------
let tablesPromise = null;

/** Build (once) and return the hash lookup tables. */
export function getHashTables() {
  if (!tablesPromise) {
    tablesPromise = (async () => {
      const db = await getExportDb();
      return buildTables(db);
    })();
    tablesPromise.catch(() => { tablesPromise = null; });
  }
  return tablesPromise;
}

const now = () => (typeof performance !== 'undefined' && performance.now) ? performance.now() : Date.now();

function reverseStr(s) { let o = ''; for (let i = s.length - 1; i >= 0; i--) o += s[i]; return o; }
function rotateStr(s) { return s.length > 1 ? s.slice(1) + s[0] : s; }

/**
 * Build the tables from an ExportDb. Entry kinds: 0 = function name,
 * 1 = module+function pair (block_api), 2 = module name. Decoy 0 = real,
 * 1 = reversed names, 2 = rotated names.
 */
export function buildTables(db) {
  const t0 = now();
  // distinct names and (module, name) pairs
  const nameIdx = new Map();
  const names = [];
  const nameModules = [];
  const pairs = []; // [moduleIndex, nameIndex]
  const pairSeen = new Set();
  const moduleIdx = new Map();
  const modules = [];
  const addModule = (m) => { const k = m.toLowerCase(); if (!moduleIdx.has(k)) { moduleIdx.set(k, modules.length); modules.push(k); } return moduleIdx.get(k); };
  for (const m of db.modules) {
    const mi = addModule(m);
    for (const n of db.names(m)) {
      if (typeof n !== 'string' || n.length === 0) continue;
      let ni = nameIdx.get(n);
      if (ni === undefined) { ni = names.length; nameIdx.set(n, ni); names.push(n); nameModules.push([]); }
      const key = mi + ':' + ni;
      if (!pairSeen.has(key)) { pairSeen.add(key); pairs.push([mi, ni]); nameModules[ni].push(mi); }
    }
  }
  const datasetModuleCount = modules.length;
  for (const m of EXTRA_MODULES) addModule(m);

  const fnAlgs = ALGORITHMS.filter(a => !a.block);
  const total = (fnAlgs.length * names.length + pairs.length + MODULE_PRIMS.length * MODULE_ENCODINGS.length * modules.length) * 3;
  const keys = new Uint32Array(total);
  const kind = new Uint8Array(total);    // 0 fn, 1 pair, 2 module
  const decoy = new Uint8Array(total);   // 0 real, 1 reversed, 2 rotated
  const alg = new Uint16Array(total);    // algorithm index (kind 0/1) or module table index (kind 2)
  const ref = new Uint32Array(total);    // name / pair / module index
  let g = 0;

  const variants = [names, names.map(reverseStr), names.map(rotateStr)];
  // function-name tables
  for (let d = 0; d < 3; d++) {
    const list = variants[d];
    // pre-encode the three case forms with and without zero once
    const enc = { none: [], lower: [], upper: [] };
    for (const s of list) { enc.none.push(asciiBytes(s, 'none', true)); enc.lower.push(asciiBytes(s, 'lower', false)); enc.upper.push(asciiBytes(s, 'upper', false)); }
    for (const a of fnAlgs) {
      const ai = ALG_INDEX.get(a.id);
      const fn = PRIMITIVES[a.prim].fn;
      const src = enc[a.xf];
      for (let i = 0; i < list.length; i++) {
        const b = src[i];
        const len = a.xf === 'none' ? (a.nul ? b.length : b.length - 1) : b.length;
        const v = fn(b, len);
        if (lowInformation(v)) continue;
        keys[g] = v; kind[g] = 0; decoy[g] = d; alg[g] = ai; ref[g] = i; g++;
      }
    }
    // block_api pairs
    const modHash = modules.map(blockModuleHash);
    const blockAi = ALG_INDEX.get('ror13_module');
    const fnHash = enc.none.map(b => ror13(b, b.length));
    for (let p = 0; p < pairs.length; p++) {
      const v = (modHash[pairs[p][0]] + fnHash[pairs[p][1]]) >>> 0;
      if (lowInformation(v)) continue;
      keys[g] = v; kind[g] = 1; decoy[g] = d; alg[g] = blockAi; ref[g] = p; g++;
    }
    // module tables
    const mlist = d === 0 ? modules : modules.map(d === 1 ? reverseModule : rotateModule);
    let ti = 0;
    for (const pid of MODULE_PRIMS) {
      for (const e of MODULE_ENCODINGS) {
        for (let m = 0; m < mlist.length; m++) {
          const v = hashModule(pid, e.id, mlist[m]);
          if (lowInformation(v)) continue;
          keys[g] = v; kind[g] = 2; decoy[g] = d; alg[g] = ti; ref[g] = m; g++;
        }
        ti++;
      }
    }
  }
  const n = g;
  // radix sort indices by key (two 16-bit passes)
  let idx = new Uint32Array(n);
  let tmp = new Uint32Array(n);
  for (let i = 0; i < n; i++) idx[i] = i;
  for (let pass = 0; pass < 2; pass++) {
    const shift = pass * 16;
    const cnt = new Uint32Array(65537);
    for (let i = 0; i < n; i++) cnt[((keys[idx[i]] >>> shift) & 0xffff) + 1]++;
    for (let i = 0; i < 65536; i++) cnt[i + 1] += cnt[i];
    for (let i = 0; i < n; i++) { const j = idx[i]; tmp[cnt[(keys[j] >>> shift) & 0xffff]++] = j; }
    const sw = idx; idx = tmp; tmp = sw;
  }
  const sKeys = new Uint32Array(n), sKind = new Uint8Array(n), sDecoy = new Uint8Array(n), sAlg = new Uint16Array(n), sRef = new Uint32Array(n);
  for (let i = 0; i < n; i++) { const j = idx[i]; sKeys[i] = keys[j]; sKind[i] = kind[j]; sDecoy[i] = decoy[j]; sAlg[i] = alg[j]; sRef[i] = ref[j]; }
  // bucket index on the top 20 bits
  const buckets = new Uint32Array((1 << 20) + 1);
  for (let i = 0; i < n; i++) buckets[(sKeys[i] >>> 12) + 1]++;
  for (let i = 0; i < (1 << 20); i++) buckets[i + 1] += buckets[i];
  // 2^25-bit presence filter on the top 25 bits (4 MB) so most offsets cost one probe
  const filter = new Uint32Array(1 << 20);
  for (let i = 0; i < n; i++) { const t = sKeys[i] >>> 7; filter[t >>> 5] |= 1 << (t & 31); }

  // distinct real values per algorithm and per module table
  const distinct = new Float64Array(ALGORITHMS.length);
  const decoyDistinct = [new Float64Array(ALGORITHMS.length), new Float64Array(ALGORITHMS.length)];
  const moduleTableCount = MODULE_PRIMS.length * MODULE_ENCODINGS.length;
  const moduleDistinct = new Float64Array(moduleTableCount);
  {
    let i = 0;
    const seenA = [];
    while (i < n) {
      if (i + 1 >= n || sKeys[i + 1] !== sKeys[i]) {
        // fast path: unique key
        if (sKind[i] === 2) { if (sDecoy[i] === 0) moduleDistinct[sAlg[i]]++; }
        else if (sDecoy[i] === 0) distinct[sAlg[i]]++;
        else decoyDistinct[sDecoy[i] - 1][sAlg[i]]++;
        i++;
        continue;
      }
      let j = i;
      seenA.length = 0;
      while (j < n && sKeys[j] === sKeys[i]) {
        const tag = sKind[j] * 100000 + sDecoy[j] * 10000 + sAlg[j];
        if (seenA.indexOf(tag) < 0) {
          seenA.push(tag);
          if (sKind[j] === 2) { if (sDecoy[j] === 0) moduleDistinct[sAlg[j]]++; }
          else if (sDecoy[j] === 0) distinct[sAlg[j]]++;
          else decoyDistinct[sDecoy[j] - 1][sAlg[j]]++;
        }
        j++;
      }
      i = j;
    }
  }
  const moduleTables = [];
  for (const pid of MODULE_PRIMS) for (const e of MODULE_ENCODINGS) moduleTables.push({ prim: pid, encoding: e.id });
  const buildMs = now() - t0;
  return {
    keys: sKeys, kind: sKind, decoy: sDecoy, alg: sAlg, ref: sRef, buckets, filter, count: n,
    names, nameModules, pairs, modules, datasetModuleCount, moduleTables,
    distinct, decoyDistinct, moduleDistinct, buildMs
  };
}
function reverseModule(m) { const dot = m.lastIndexOf('.'); return dot > 0 ? reverseStr(m.slice(0, dot)) + m.slice(dot) : reverseStr(m); }
function rotateModule(m) { const dot = m.lastIndexOf('.'); return dot > 0 ? rotateStr(m.slice(0, dot)) + m.slice(dot) : rotateStr(m); }

// ---------------------------------------------------------------------------
// statistics
// ---------------------------------------------------------------------------
function logGamma(x) {
  // Lanczos approximation
  const c = [76.18009172947146, -86.50532032941677, 24.01409824083091, -1.231739572450155, 0.1208650973866179e-2, -0.5395239384953e-5];
  let y = x; const tmp0 = x + 5.5; const tmp = tmp0 - (x + 0.5) * Math.log(tmp0);
  let ser = 1.000000000190015;
  for (let j = 0; j < 6; j++) ser += c[j] / ++y;
  return -tmp + Math.log(2.5066282746310005 * ser / x);
}
/** log10 of P(X >= k) for X ~ Poisson(lambda). */
export function log10PoissonTail(k, lambda) {
  if (k <= 0) return 0;
  if (lambda <= 0) return -Infinity;
  // sum pmf from k upward until terms are negligible (log space)
  const logPmf = (i) => -lambda + i * Math.log(lambda) - logGamma(i + 1);
  if (lambda > k) {
    // lower tail is small; compute 1 - P(X < k)
    let s = 0; for (let i = 0; i < k; i++) s += Math.exp(logPmf(i));
    return Math.log10(Math.max(1e-300, 1 - s));
  }
  let maxL = logPmf(k);
  let sum = 0;
  for (let i = k; i < k + 2000; i++) {
    const l = logPmf(i);
    sum += Math.exp(l - maxL);
    if (l - maxL < -40) break;
  }
  return (maxL + Math.log(sum)) / Math.LN10;
}

function maxDistinctInWindow(hits, W) {
  // hits sorted by offset: [{offset, value}]
  let best = 0, bestStart = 0, left = 0;
  const counts = new Map();
  let distinct = 0;
  for (let right = 0; right < hits.length; right++) {
    const v = hits[right].value;
    const c = counts.get(v) || 0;
    if (c === 0) distinct++;
    counts.set(v, c + 1);
    while (hits[right].offset - hits[left].offset >= W) {
      const lv = hits[left].value;
      const lc = counts.get(lv) - 1;
      counts.set(lv, lc);
      if (lc === 0) distinct--;
      left++;
    }
    if (distinct > best) { best = distinct; bestStart = hits[left].offset; }
  }
  return { k: best, start: bestStart };
}

function significance(hits, distinctCount, N, S, decoyMean, decoySum, nAlgs) {
  const lambdaTheory = S * N / 4294967296;
  const lambda = decoySum > 1 ? Math.max(lambdaTheory, decoyMean) : lambdaTheory;
  const inflate = lambdaTheory > 0 ? lambda / lambdaTheory : 1;
  const tests = [];
  tests.push({ test: 'global', k: distinctCount, lambda, log10p: log10PoissonTail(distinctCount, lambda) });
  for (const W of WINDOW_SIZES) {
    if (W >= S && W !== WINDOW_SIZES[0]) continue;
    const { k, start } = maxDistinctInWindow(hits, W);
    const lw = Math.min(W, S) * N / 4294967296 * inflate;
    const nWin = Math.max(1, S / W);
    const lp = log10PoissonTail(k, lw) + Math.log10(nWin * (k + 1));
    tests.push({ test: 'window' + W, k, start, lambda: lw, log10p: Math.min(0, lp) });
  }
  let best = tests[0];
  for (const t of tests) if (t.log10p < best.log10p) best = t;
  const log10Adj = Math.min(0, best.log10p + Math.log10(tests.length) + Math.log10(nAlgs));
  return { lambdaTheory, lambda, tests, best, score: -log10Adj };
}

// ---------------------------------------------------------------------------
// scan
// ---------------------------------------------------------------------------
function sectionMapper(bytes) {
  let pe = null;
  try { pe = parsePE(bytes); } catch { pe = null; }
  if (!pe || pe.error) return { pe: null, map: () => ({ rva: null, section: null }) };
  const secs = pe.sections.filter(s => s.rawPointer > 0 && s.rawSize > 0);
  return {
    pe,
    map: (off) => {
      for (const s of secs) {
        if (off >= s.rawPointer && off < s.rawPointer + s.rawSize) return { rva: s.virtualAddress + (off - s.rawPointer), section: s.name };
      }
      if (off < (pe.sizeOfHeaders || 0)) return { rva: off, section: '(headers)' };
      if (pe.overlaySize > 0 && off >= pe.overlayOffset) return { rva: null, section: '(overlay)' };
      return { rva: null, section: null };
    }
  };
}

/**
 * Resolve API-name hash constants in a file or shellcode blob.
 * Returns { algorithms, notSignificant, moduleHashes, moduleHashesNotSignificant,
 *   result, finding, stats, warnings }.
 */
export async function resolveApiHashes(bytes, options = {}) {
  const warnings = [];
  if (!(bytes instanceof Uint8Array)) bytes = Uint8Array.from(bytes || []);
  const T = options.tables || await getHashTables();
  const t0 = now();
  const n = bytes.length;
  const S = Math.max(0, n - 3);
  const { keys, buckets, filter, kind, decoy, alg, ref } = T;
  // raw hit list: offset, table entry
  let hOff = new Uint32Array(1024), hEnt = new Uint32Array(1024), hc = 0;
  if (n >= 4) {
    let v = (bytes[0] | (bytes[1] << 8) | (bytes[2] << 16)) << 8;
    for (let i = 0; i + 3 < n; i++) {
      v = ((v >>> 8) | (bytes[i + 3] << 24)) >>> 0;
      const t = v >>> 7;
      if ((filter[t >>> 5] & (1 << (t & 31))) === 0) continue;
      const b = v >>> 12;
      let s = buckets[b];
      const e = buckets[b + 1];
      for (; s < e; s++) {
        if (keys[s] === v) {
          if (hc === hOff.length) {
            const no = new Uint32Array(hc * 2); no.set(hOff); hOff = no;
            const ne = new Uint32Array(hc * 2); ne.set(hEnt); hEnt = ne;
          }
          hOff[hc] = i; hEnt[hc] = s; hc++;
        }
      }
    }
  }
  const scanMs = now() - t0;
  const { pe, map } = sectionMapper(bytes);

  // group per algorithm
  const nA = ALGORITHMS.length;
  const real = Array.from({ length: nA }, () => new Map()); // offset -> {value, entries[]}
  const decoyVals = [Array.from({ length: nA }, () => new Set()), Array.from({ length: nA }, () => new Set())];
  const decoyHitLists = [Array.from({ length: nA }, () => []), Array.from({ length: nA }, () => [])];
  const modHits = new Map(); // offset -> [{table, ref, value}]
  const modDecoy = [new Set(), new Set()];
  for (let h = 0; h < hc; h++) {
    const s = hEnt[h], off = hOff[h];
    if (kind[s] === 2) {
      if (decoy[s] === 0) { if (!modHits.has(off)) modHits.set(off, []); modHits.get(off).push({ table: alg[s], ref: ref[s], value: keys[s] }); }
      else modDecoy[decoy[s] - 1].add(alg[s] + ':' + keys[s]);
      continue;
    }
    const a = alg[s];
    if (decoy[s] === 0) {
      let r = real[a].get(off);
      if (!r) { r = { offset: off, value: keys[s], entries: [] }; real[a].set(off, r); }
      r.entries.push(s);
    } else { decoyVals[decoy[s] - 1][a].add(keys[s]); decoyHitLists[decoy[s] - 1][a].push({ offset: off, value: keys[s] }); }
  }

  const nameOfEntry = (s) => {
    if (kind[s] === 1) { const [mi, ni] = T.pairs[ref[s]]; return [{ fn: T.names[ni], label: T.modules[mi] + '!' + T.names[ni] }]; }
    const ni = ref[s];
    const mods = T.nameModules[ni];
    return mods.map(mi => ({ fn: T.names[ni], label: T.modules[mi] + '!' + T.names[ni] }));
  };

  const algorithms = [];
  const notSignificant = [];
  for (let a = 0; a < nA; a++) {
    const A = ALGORITHMS[a];
    const hits = [...real[a].values()].sort((x, y) => x.offset - y.offset);
    const distinctValues = new Set(hits.map(h => h.value));
    const d1 = decoyVals[0][a].size, d2 = decoyVals[1][a].size;
    const sig = significance(hits, distinctValues.size, T.distinct[a], S, (d1 + d2) / 2, d1 + d2, nA);
    // empirical null: the same statistic on the decoy tables of this algorithm
    let decoyScore = 0;
    for (let d = 0; d < 2; d++) {
      const dh = decoyHitLists[d][a]; // already in offset order
      if (!dh.length) continue;
      const ds = significance(dh, decoyVals[d][a].size, T.decoyDistinct[d][a], S, (d1 + d2) / 2, d1 + d2, nA);
      decoyScore = Math.max(decoyScore, ds.score);
    }
    const rawScore = sig.score;
    sig.score = Math.max(0, rawScore - decoyScore);
    const base = {
      id: A.id, label: A.label, primitive: A.prim,
      distinctValues: distinctValues.size, hitCount: hits.length,
      expectedRandom: round(sig.lambda), expectedRandomTheory: round(sig.lambdaTheory),
      decoyHits: [d1, d2], score: round(sig.score), rawScore: round(rawScore), decoyScore: round(decoyScore), bestTest: sig.best.test, bestTestK: sig.best.k,
      tableSize: T.distinct[a]
    };
    if (sig.score >= SCORE_THRESHOLD && distinctValues.size >= MIN_DISTINCT) {
      const outHits = hits.map(h => {
        const loc = map(h.offset);
        const labels = [];
        const fns = new Set();
        for (const s of h.entries) for (const x of nameOfEntry(s)) { labels.push(x.label); fns.add(x.fn); }
        return { offset: h.offset, rva: loc.rva, section: loc.section, value: hex8(h.value), names: [...new Set(labels)].sort(), functions: [...fns].sort() };
      });
      // a hit is clustered when another hit with a different value lies within CLUSTER_GAP bytes
      for (let i = 0; i < outHits.length; i++) {
        let c = false;
        for (let j = i - 1; j >= 0 && outHits[i].offset - outHits[j].offset <= CLUSTER_GAP; j--) if (outHits[j].value !== outHits[i].value) { c = true; break; }
        for (let j = i + 1; !c && j < outHits.length && outHits[j].offset - outHits[i].offset <= CLUSTER_GAP; j++) if (outHits[j].value !== outHits[i].value) { c = true; break; }
        outHits[i].clustered = c;
      }
      const allFns = new Set(); for (const h of outHits) for (const f of h.functions) allFns.add(f);
      const core = [...allFns].filter(f => CORE_NAMES.has(f)).sort();
      algorithms.push({ ...base, hits: outHits, functions: [...allFns].sort(), coreFunctions: core, valueSet: distinctValues, family: A.prim });
    } else {
      // Exact matches below the threshold are kept for the analyst (verdict unchanged):
      // one or two resolved names can be a real resolver or chance.
      if (hits.length) {
        base.hits = hits.map(h => {
          const loc = map(h.offset);
          const labels = [];
          for (const s of h.entries) for (const x of nameOfEntry(s)) labels.push(x.label);
          return { offset: h.offset, rva: loc.rva, section: loc.section, value: hex8(h.value), names: [...new Set(labels)].sort() };
        });
      }
      notSignificant.push(base);
    }
  }
  algorithms.sort((x, y) => y.score - x.score);
  // alias: identical / subset value sets of a stronger algorithm (case variants agree on names without letters to change)
  for (let i = 0; i < algorithms.length; i++) {
    for (let j = 0; j < i; j++) {
      const big = algorithms[j].valueSet, small = algorithms[i].valueSet;
      let sub = true; for (const v of small) if (!big.has(v)) { sub = false; break; }
      if (sub && !algorithms[j].aliasOf) { algorithms[i].aliasOf = algorithms[j].id; break; }
    }
  }
  for (const x of algorithms) delete x.valueSet;

  // module hashes: kept when the primitive matches a significant algorithm
  const sigPrims = new Set(algorithms.map(x => x.family));
  const moduleHashes = [];
  let moduleHashesNotSignificant = 0;
  for (const [off, list] of [...modHits.entries()].sort((x, y) => x[0] - y[0])) {
    for (const m of list) {
      const t = T.moduleTables[m.table];
      if (sigPrims.has(t.prim)) {
        const loc = map(off);
        const near = algorithms.some(x => x.family === t.prim && x.hits.some(h => Math.abs(h.offset - off) <= MODULE_NEAR));
        moduleHashes.push({ offset: off, rva: loc.rva, section: loc.section, value: hex8(m.value), module: T.modules[m.ref], primitive: t.prim, encoding: t.encoding, nearFunctionHits: near });
      } else moduleHashesNotSignificant++;
    }
  }

  const detected = algorithms.length > 0;
  const result = detected
    ? 'API hashing detected: ' + algorithms.filter(a => !a.aliasOf).map(a => a.label + ' (' + a.functions.length + ' functions, score ' + a.score.toFixed(1) + ')').join('; ')
    : 'No significant API hashing: no algorithm resolved more functions than chance predicts for this file size.';
  if (n < 4) warnings.push('Input shorter than 4 bytes; nothing to scan.');
  return {
    algorithms, notSignificant, moduleHashes, moduleHashesNotSignificant,
    result, detected,
    finding: detected ? { text: FINDING_TEXT, attack: ATTACK_ID } : null,
    stats: {
      size: n, scannedOffsets: S, rawTableHits: hc, scanMs: round(scanMs), buildMs: round(T.buildMs),
      tableEntries: T.count, names: T.names.length, pairs: T.pairs.length, modules: T.modules.length,
      threshold: SCORE_THRESHOLD, minDistinct: MIN_DISTINCT, format: pe ? pe.format : 'raw'
    },
    warnings
  };
}

function round(x) { return Math.round(x * 1000) / 1000; }
function hex8(v) { return '0x' + (v >>> 0).toString(16).toUpperCase().padStart(8, '0'); }
function fmtExp(x) { return x === 0 ? '0' : (x < 0.001 ? x.toExponential(2) : String(round(x))); }

// ---------------------------------------------------------------------------
// compute table for names
// ---------------------------------------------------------------------------
/**
 * Hash every given name with every algorithm. Entries "module!function" also
 * get the block_api combined hash; entries that look like module names
 * (ending in .dll/.exe/.sys/.drv) also get every module encoding.
 */
export function computeApiHashes(namesList) {
  const rows = [];
  for (const raw of namesList) {
    const item = raw.trim();
    if (!item) continue;
    let moduleName = null, fn = item;
    const bang = item.indexOf('!');
    if (bang > 0) { moduleName = item.slice(0, bang); fn = item.slice(bang + 1); }
    const isModule = !moduleName && /\.(dll|exe|sys|drv|ocx|cpl)$/i.test(item);
    const row = { input: item, module: moduleName, function: isModule ? null : fn, functionHashes: {}, moduleHashes: {} };
    if (!isModule) {
      for (const a of ALGORITHMS) {
        const v = hashName(a.id, fn, moduleName);
        row.functionHashes[a.id] = v == null ? null : hex8(v);
      }
    }
    const modName = isModule ? item : moduleName;
    if (modName) {
      for (const p of MODULE_PRIMS) for (const e of MODULE_ENCODINGS) row.moduleHashes[p + '/' + e.id] = hex8(hashModule(p, e.id, modName));
    }
    rows.push(row);
  }
  return rows;
}

// ---------------------------------------------------------------------------
// reports
// ---------------------------------------------------------------------------
function locStr(h) {
  return 'offset 0x' + h.offset.toString(16) + (h.rva != null ? ' rva 0x' + h.rva.toString(16) : '') + (h.section ? ' [' + h.section + ']' : '');
}

export function formatApiHashReport(r) {
  const L = [];
  L.push('API Hash Resolution');
  L.push('===================');
  L.push('Input: ' + r.stats.size + ' bytes (' + r.stats.format + '), ' + r.stats.scannedOffsets + ' offsets scanned for 32-bit little-endian constants');
  L.push('Tables: ' + r.stats.names + ' function names, ' + r.stats.pairs + ' module+function pairs, ' + r.stats.modules + ' module names, ' + ALGORITHMS.length + ' function algorithms, ' + r.stats.tableEntries + ' table entries incl. decoys (built in ' + r.stats.buildMs.toFixed(0) + ' ms, scan ' + r.stats.scanMs.toFixed(0) + ' ms)');
  L.push('Significance: score = -log10(p) after correction for ' + (WINDOW_SIZES.length + 1) + ' tests and ' + ALGORITHMS.length + ' algorithms, minus the score decoy tables reach on this file; reported when score >= ' + SCORE_THRESHOLD + ' and >= ' + MIN_DISTINCT + ' distinct functions');
  L.push('');
  L.push('Result: ' + r.result);
  if (r.finding) L.push('Finding: ' + r.finding.text + ' (ATT&CK ' + r.finding.attack + ')');
  for (const a of r.algorithms) {
    L.push('');
    L.push(a.label + (a.aliasOf ? ' (same values as ' + a.aliasOf + ')' : ''));
    L.push('-'.repeat(Math.min(78, a.label.length + (a.aliasOf ? 20 + a.aliasOf.length : 0))));
    L.push('  algorithm id: ' + a.id + ', score ' + a.score.toFixed(1) + ' (strongest test ' + a.bestTest + ', k=' + a.bestTestK + ')');
    L.push('  distinct values ' + a.distinctValues + ', expected by chance ' + fmtExp(a.expectedRandom) + ' (theory ' + fmtExp(a.expectedRandomTheory) + ', decoy hits ' + a.decoyHits.join('/') + '); raw score ' + a.rawScore.toFixed(1) + ' minus decoy score ' + a.decoyScore.toFixed(1));
    if (a.coreFunctions.length) L.push('  resolver core functions present: ' + a.coreFunctions.join(', '));
    for (const h of a.hits) L.push('  ' + h.value + '  ' + locStr(h) + '  ' + h.names.join(', ') + (h.clustered ? '' : '  (isolated, may be chance)'));
  }
  if (r.moduleHashes.length) {
    L.push('');
    L.push('Module name hashes (primitives of significant algorithms)');
    L.push('-------------------------------------------------------');
    for (const m of r.moduleHashes) L.push('  ' + m.value + '  ' + locStr(m) + '  ' + m.module + '  ' + m.primitive + ' / ' + m.encoding + (m.nearFunctionHits ? '' : '  (not near a function hash, may be chance)'));
  }
  L.push('');
  L.push('Not significant (distinct values / expected by chance / score):');
  for (const a of r.notSignificant) L.push('  ' + a.id.padEnd(14) + ' ' + String(a.distinctValues).padStart(5) + ' / ' + fmtExp(a.expectedRandom).padStart(9) + ' / ' + a.score.toFixed(1));
  L.push('  module name hashes for other primitives: ' + r.moduleHashesNotSignificant);
  const sub = r.notSignificant.filter(a => a.hits && a.hits.length);
  if (sub.length) {
    L.push('');
    L.push('Exact matches below the significance threshold (NOT significant: too few functions or too likely by chance for this file size; listed for review only, they do not change the verdict):');
    for (const a of sub) {
      L.push('  ' + a.label + ' (' + a.id + '), ' + a.distinctValues + ' distinct value(s), score ' + a.score.toFixed(1));
      for (const h of a.hits) L.push('    ' + h.value + '  ' + locStr(h) + '  ' + h.names.join(', '));
    }
  }
  for (const w of r.warnings) L.push('Warning: ' + w);
  return L.join('\n');
}

export async function apiHashResolveReport(input) {
  try {
    const bytes = toBytes(input);
    if (!bytes.length) return 'Error: empty input.';
    const r = await resolveApiHashes(bytes);
    return formatApiHashReport(r);
  } catch (e) {
    return 'Error: ' + (e && e.message ? e.message : String(e));
  }
}

export function apiHashComputeReport(input) {
  try {
    const list = String(input == null ? '' : input).split(/[\s,;]+/).filter(Boolean);
    if (!list.length) return 'Error: give one or more function names (module!function for the block_api hash, or module names such as kernel32.dll).';
    const rows = computeApiHashes(list);
    const L = ['API Hash Compute', '================', ''];
    for (const r of rows) {
      L.push(r.input);
      L.push('-'.repeat(Math.min(78, r.input.length)));
      for (const a of ALGORITHMS) {
        if (!(a.id in r.functionHashes)) continue;
        const v = r.functionHashes[a.id];
        L.push('  ' + a.id.padEnd(14) + ' ' + (v == null ? '(needs module!function)' : v) + '  ' + a.label);
      }
      for (const k of Object.keys(r.moduleHashes)) L.push('  module ' + k.padEnd(28) + ' ' + r.moduleHashes[k]);
      L.push('');
    }
    return L.join('\n').trimEnd();
  } catch (e) {
    return 'Error: ' + (e && e.message ? e.message : String(e));
  }
}

export const OPS = [
  { id: 'api_hash_resolve', name: 'API Hash Resolve', category: 'binary_analysis', func: apiHashResolveReport, params: [] },
  { id: 'api_hash_compute', name: 'API Hash Compute', category: 'binary_analysis', func: apiHashComputeReport, params: [] }
];
