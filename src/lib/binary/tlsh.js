/**
 * TLSH (Trend Micro Locality Sensitive Hash) - port of the reference
 * implementation in its default configuration: 128 effective buckets,
 * 1-byte checksum, sliding window of 5, "T1" version prefix, minimum input
 * length 50 bytes (256 in conservative mode).
 *
 * Distance follows the reference totalDiff() with the length component
 * enabled (default) or disabled ("no length" variant).
 */

import { toBytes } from './binUtils.js';

// Pearson's sample random table (reference v_table)
const V_TABLE = new Uint8Array([
  1, 87, 49, 12, 176, 178, 102, 166, 121, 193, 6, 84, 249, 230, 44, 163,
  14, 197, 213, 181, 161, 85, 218, 80, 64, 239, 24, 226, 236, 142, 38, 200,
  110, 177, 104, 103, 141, 253, 255, 50, 77, 101, 81, 18, 45, 96, 31, 222,
  25, 107, 190, 70, 86, 237, 240, 34, 72, 242, 20, 214, 244, 227, 149, 235,
  97, 234, 57, 22, 60, 250, 82, 175, 208, 5, 127, 199, 111, 62, 135, 248,
  174, 169, 211, 58, 66, 154, 106, 195, 245, 171, 17, 187, 182, 179, 0, 243,
  132, 56, 148, 75, 128, 133, 158, 100, 130, 126, 91, 13, 153, 246, 216, 219,
  119, 68, 223, 78, 83, 88, 201, 99, 122, 11, 92, 32, 136, 114, 52, 10,
  138, 30, 48, 183, 156, 35, 61, 26, 143, 74, 251, 94, 129, 162, 63, 152,
  170, 7, 115, 167, 241, 206, 3, 150, 55, 59, 151, 220, 90, 53, 23, 131,
  125, 173, 15, 238, 79, 95, 89, 16, 105, 137, 225, 224, 217, 160, 37, 123,
  118, 73, 2, 157, 46, 116, 9, 145, 134, 228, 207, 212, 202, 215, 69, 229,
  27, 188, 67, 124, 168, 252, 42, 4, 29, 108, 21, 247, 19, 205, 39, 203,
  233, 40, 186, 147, 198, 192, 155, 33, 164, 191, 98, 204, 165, 180, 117, 76,
  140, 36, 210, 172, 41, 54, 159, 8, 185, 232, 113, 196, 231, 47, 146, 120,
  51, 65, 28, 144, 254, 221, 93, 189, 194, 139, 112, 43, 71, 109, 184, 209
]);

// Upper bounds of the length buckets used by l_capturing() (reference topval table)
const TOPVAL = [
  1, 2, 3, 5, 7, 11, 17, 25, 38, 57, 86, 129, 194, 291, 437, 656, 854, 1110, 1443, 1876,
  2439, 3171, 3475, 3823, 4205, 4626, 5088, 5597, 6157, 6772, 7450, 8195, 9014, 9916, 10907, 11998,
  13198, 14518, 15970, 17567, 19323, 21256, 23382, 25720, 28292, 31121, 34233, 37656, 41422, 45564,
  50121, 55133, 60646, 66711, 73382, 80721, 88793, 97672, 107439, 118183, 130002, 143002, 157302,
  173032, 190335, 209369, 230306, 253337, 278670, 306538, 337191, 370911, 408002, 448802, 493682,
  543050, 597356, 657091, 722800, 795081, 874589, 962048, 1058252, 1164078, 1280486, 1408534,
  1549388, 1704327, 1874759, 2062236, 2268459, 2495305, 2744836, 3019320, 3321252, 3653374,
  4018711, 4420582, 4862641, 5348905, 5883796, 6472176, 7119394, 7831333, 8614467, 9475909,
  10423501, 11465851, 12612437, 13873681, 15261050, 16787154, 18465870, 20312458, 22343706,
  24578077, 27035886, 29739474, 32713425, 35984770, 39583245, 43541573, 47895730, 52685306,
  57953837, 63749221, 70124148, 77136564, 84850228, 93335252, 102668779, 112935659, 124229227,
  136652151, 150317384, 165349128, 181884040, 200072456, 220079703, 242087671, 266296456,
  292926096, 322218735, 354440623, 389884688, 428873168, 471760495, 518936559, 570830240,
  627913311, 690704607, 759775136, 835752671, 919327967, 1011260767, 1112386880, 1223623232,
  1345985727, 1480584256, 1628642751, 1791507135, 1970657856, 2167723648, 2384496256,
  2622945920, 2885240448, 3173764736, 3491141248, 3840255616, 4224281216
];

const MIN_DATA_LENGTH = 50;
const MIN_CONSERVATIVE_DATA_LENGTH = 256;
const CODE_SIZE = 32;
const EFF_BUCKETS = 128;

function bmap(ms, i, j, k) {
  return V_TABLE[V_TABLE[V_TABLE[ms ^ i] ^ j] ^ k];
}

// reference l_capturing(): binary search in TOPVAL
function lCapturing(len) {
  let bottom = 0, top = 170, idx = 85;
  for (let guard = 0; guard < 64; guard++) {
    if (idx === 0) return 0;
    if (len <= TOPVAL[idx] && len > TOPVAL[idx - 1]) return idx;
    if (len < TOPVAL[idx]) top = idx - 1; else bottom = idx + 1;
    idx = (bottom + top) >> 1;
    if (idx >= 170) return 169 & 0xff; // beyond 4 GiB - not reachable for in-memory data
  }
  return idx & 0xff;
}

function modDiff(x, y, R) {
  let dl, dr;
  if (y > x) { dl = y - x; dr = x + R - y; } else { dl = x - y; dr = y + R - x; }
  return dl > dr ? dr : dl;
}

const swapNibbles = (b) => ((b >> 4) & 0x0f) | ((b & 0x0f) << 4);

/**
 * Compute the TLSH digest and its components.
 * @returns {{ digest: string|null, valid: boolean, reason?: string, checksum, lvalue, q1ratio, q2ratio, code: number[], length: number, quartiles?: number[], nonZeroBuckets?: number }}
 */
export function tlshDigest(bytes, { conservative = false } = {}) {
  const len = bytes.length;
  const res = { digest: null, valid: false, length: len };
  if (!conservative && len < MIN_DATA_LENGTH) { res.reason = `input shorter than ${MIN_DATA_LENGTH} bytes`; return res; }
  if (conservative && len < MIN_CONSERVATIVE_DATA_LENGTH) { res.reason = `input shorter than ${MIN_CONSERVATIVE_DATA_LENGTH} bytes (conservative mode)`; return res; }

  const bucket = new Uint32Array(256);
  let checksum = 0;
  for (let i = 4; i < len; i++) {
    const a4 = bytes[i], a3 = bytes[i - 1], a2 = bytes[i - 2], a1 = bytes[i - 3], a0 = bytes[i - 4];
    checksum = bmap(1, a4, a3, checksum);
    bucket[bmap(49, a4, a3, a2)]++;
    bucket[bmap(12, a4, a3, a1)]++;
    bucket[bmap(178, a4, a2, a1)]++;
    bucket[bmap(166, a4, a2, a0)]++;
    bucket[bmap(84, a4, a3, a0)]++;
    bucket[bmap(230, a4, a1, a0)]++;
  }

  const sorted = Array.from(bucket.subarray(0, EFF_BUCKETS)).sort((a, b) => a - b);
  const q1 = sorted[EFF_BUCKETS / 4 - 1];
  const q2 = sorted[EFF_BUCKETS / 2 - 1];
  const q3 = sorted[EFF_BUCKETS - EFF_BUCKETS / 4 - 1];
  res.quartiles = [q1, q2, q3];
  if (q3 === 0) { res.reason = 'not enough variation in the input (third quartile is zero)'; return res; }
  let nonzero = 0;
  for (let i = 0; i < EFF_BUCKETS; i++) if (bucket[i] > 0) nonzero++;
  res.nonZeroBuckets = nonzero;
  if (nonzero <= 4 * CODE_SIZE / 2) { res.reason = `not enough variation in the input (only ${nonzero} of 128 buckets used; more than 64 required)`; return res; }

  const code = new Array(CODE_SIZE);
  for (let i = 0; i < CODE_SIZE; i++) {
    let h = 0;
    for (let j = 0; j < 4; j++) {
      const k = bucket[4 * i + j];
      if (q3 < k) h += 3 << (j * 2);
      else if (q2 < k) h += 2 << (j * 2);
      else if (q1 < k) h += 1 << (j * 2);
    }
    code[i] = h;
  }
  const lvalue = lCapturing(len);
  const q1ratio = Math.floor((q1 * 100) / q3) % 16;
  const q2ratio = Math.floor((q2 * 100) / q3) % 16;
  const qb = (q1ratio & 0x0f) | ((q2ratio & 0x0f) << 4);

  const out = [swapNibbles(checksum), swapNibbles(lvalue), swapNibbles(qb)];
  for (let i = 0; i < CODE_SIZE; i++) out.push(code[CODE_SIZE - 1 - i]);
  let hexs = 'T1';
  for (const b of out) hexs += b.toString(16).toUpperCase().padStart(2, '0');

  Object.assign(res, { digest: hexs, valid: true, checksum, lvalue, q1ratio, q2ratio, code });
  return res;
}

/** Digest string only (or null when the input cannot be hashed). */
export function tlshHash(bytes, opts) {
  return tlshDigest(bytes, opts).digest;
}

/**
 * Parse a 72-char "T1..." or 70-char legacy digest into components.
 * @returns {{ checksum, lvalue, q1ratio, q2ratio, code: number[] } | null}
 */
export function parseTlsh(str) {
  if (typeof str !== 'string') return null;
  let s = str.trim();
  if (/^T1/i.test(s)) s = s.slice(2);
  if (!/^[0-9a-fA-F]{70}$/.test(s)) return null;
  const b = [];
  for (let i = 0; i < 70; i += 2) b.push(parseInt(s.substr(i, 2), 16));
  const qb = swapNibbles(b[2]);
  const code = new Array(CODE_SIZE);
  for (let i = 0; i < CODE_SIZE; i++) code[i] = b[3 + CODE_SIZE - 1 - i];
  return { checksum: swapNibbles(b[0]), lvalue: swapNibbles(b[1]), q1ratio: qb & 0x0f, q2ratio: (qb >> 4) & 0x0f, code };
}

// bit-pair difference between two code bytes: |a-b| per 2-bit pair, a difference of 3 counts 6
function byteDiff(x, y) {
  let d = 0;
  for (let p = 0; p < 4; p++) {
    const a = (x >> (p * 2)) & 3, b = (y >> (p * 2)) & 3;
    const t = Math.abs(a - b);
    d += t === 3 ? 6 : t;
  }
  return d;
}

/**
 * Distance between two TLSH digests (strings or parsed objects). 0 = identical,
 * larger = more different. Returns null if a digest cannot be parsed.
 */
export function tlshDistance(a, b, { lengthDiff = true } = {}) {
  const x = typeof a === 'string' ? parseTlsh(a) : a;
  const y = typeof b === 'string' ? parseTlsh(b) : b;
  if (!x || !y) return null;
  let diff = 0;
  if (lengthDiff) {
    const ldiff = modDiff(x.lvalue, y.lvalue, 256);
    if (ldiff === 0) diff = 0;
    else if (ldiff === 1) diff = 1;
    else diff += ldiff * 12;
  }
  const q1diff = modDiff(x.q1ratio, y.q1ratio, 16);
  diff += q1diff <= 1 ? q1diff : (q1diff - 1) * 12;
  const q2diff = modDiff(x.q2ratio, y.q2ratio, 16);
  diff += q2diff <= 1 ? q2diff : (q2diff - 1) * 12;
  if (x.checksum !== y.checksum) diff++;
  for (let i = 0; i < CODE_SIZE; i++) diff += byteDiff(x.code[i], y.code[i]);
  return diff;
}

function similarityLabel(d) {
  if (d === 0) return 'identical digest';
  if (d <= 30) return 'very similar';
  if (d <= 70) return 'similar';
  if (d <= 150) return 'weakly related';
  return 'unrelated';
}

// ===========================================================================
// Report functions
// ===========================================================================
export function tlshReport(input) {
  let bytes;
  try { bytes = toBytes(input); } catch (e) { return 'Error: could not decode input bytes: ' + e.message; }
  if (!bytes.length) return 'Error: no input bytes supplied.';
  const r = tlshDigest(bytes);
  const L = ['TLSH (locality sensitive hash)', '='.repeat(60)];
  L.push(`Input length:   ${bytes.length} bytes`);
  if (!r.valid) {
    L.push('Digest:         TNULL (no digest)');
    L.push('Reason:         ' + r.reason);
    return L.join('\n');
  }
  L.push(`Digest:         ${r.digest}`);
  L.push(`Checksum:       0x${r.checksum.toString(16).padStart(2, '0')}`);
  L.push(`L value:        ${r.lvalue} (length bucket)`);
  L.push(`Q1 ratio:       ${r.q1ratio}`);
  L.push(`Q2 ratio:       ${r.q2ratio}`);
  L.push(`Quartiles:      q1=${r.quartiles[0]} q2=${r.quartiles[1]} q3=${r.quartiles[2]}`);
  L.push(`Buckets used:   ${r.nonZeroBuckets} of 128`);
  const c = tlshDigest(bytes, { conservative: true });
  L.push(`Conservative:   ${c.valid ? c.digest : 'n/a (' + c.reason + ')'}`);
  L.push('');
  L.push('Compare two digests with the TLSH Compare operation: distance 0 means identical;');
  L.push('roughly <= 30 very similar, <= 70 similar, larger values increasingly unrelated.');
  return L.join('\n');
}

export function tlshCompareReport(input, tlshOther = '') {
  const other = String(tlshOther || '').trim();
  const s = (input == null ? '' : String(input)).trim();
  let first;
  let firstSource = 'digest';
  if (parseTlsh(s)) first = s.replace(/^t1/i, 'T1');
  else {
    let bytes;
    try { bytes = toBytes(s); } catch (e) { return 'Error: could not decode input bytes: ' + e.message; }
    if (!bytes.length) return 'Error: no input supplied.';
    const d = tlshDigest(bytes);
    if (!d.valid) return 'Error: input cannot be hashed: ' + d.reason;
    first = d.digest; firstSource = `computed from ${bytes.length} input bytes`;
  }
  if (!other) return 'Error: supply the other TLSH digest in the "Other TLSH digest" parameter.';
  if (!parseTlsh(other)) return 'Error: the other digest is not a valid TLSH digest (expected T1 followed by 70 hex characters).';
  const d = tlshDistance(first, other);
  const dn = tlshDistance(first, other, { lengthDiff: false });
  const L = ['TLSH Distance', '='.repeat(60)];
  L.push(`Digest A:       ${first}  (${firstSource})`);
  L.push(`Digest B:       ${other}`);
  L.push(`Distance:       ${d}  (${similarityLabel(d)})`);
  L.push(`Distance (length component ignored): ${dn}`);
  return L.join('\n');
}

export const PARAMS = {
  tlshOther: {
    type: 'text',
    label: 'Other TLSH digest',
    description: 'TLSH digest (T1 + 70 hex characters) to compare the input against. The input may be a digest or file bytes.',
    default: ''
  }
};

export const OPS = [
  { id: 'tlsh', name: 'TLSH Hash', category: 'binary_analysis', func: tlshReport, params: [] },
  { id: 'tlsh_compare', name: 'TLSH Compare', category: 'binary_analysis', func: tlshCompareReport, params: ['tlshOther'] }
];
