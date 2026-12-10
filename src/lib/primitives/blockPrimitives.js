// Block-cipher construction kit - browser-safe pure ESM.
// The GENERIC blocks (sbox_generate, sub_bytes, shift_rows, mix_columns,
// linear_layer, permute_*, feistel_round, swap_halves, add_mod/sub_mod,
// rotate_*, xor_blocks, round_constant, lfsr_step, pads) are fully
// parametrized with no algorithm baked in, so a user can build their own SPN,
// Feistel or ARX cipher. The aes_* ops are thin PRESETS that delegate to those
// generic blocks with AES parameters, and the kit rebuilds AES-128/192/256
// exactly (FIPS-197 KAT). Every op takes a hex string and returns a hex string;
// reversible ops ship with their inverse.

import {
  gfMulByte, gfInvByte, hexToBytes, bytesToHex, cleanHex, parsePoly
} from './gf.js';

// --- AES S-box, computed from the GF inverse + affine transform ----------
// (Not a magic table: derived so it is explainable and verifiable.)
function rotl8(b, n) {
  return ((b << n) | (b >>> (8 - n))) & 0xff;
}

function buildSboxes() {
  const sbox = new Uint8Array(256);
  for (let i = 0; i < 256; i++) {
    const b = gfInvByte(i); // inverse in the AES field (0 -> 0)
    sbox[i] = (b ^ rotl8(b, 1) ^ rotl8(b, 2) ^ rotl8(b, 3) ^ rotl8(b, 4) ^ 0x63) & 0xff;
  }
  const invSbox = new Uint8Array(256);
  for (let i = 0; i < 256; i++) invSbox[sbox[i]] = i;
  return { sbox, invSbox };
}

const { sbox: SBOX, invSbox: INV_SBOX } = buildSboxes();

export function aesSboxTable() { return SBOX; }
export function aesInvSboxTable() { return INV_SBOX; }

// AES S-box as a 256-byte hex table, reused by the aes_subbytes preset.
const AES_SBOX_HEX = bytesToHex(SBOX);

// --- small parse helpers (shared by the generic blocks) ------------------
// Empty -> def; an explicit value below 1 (e.g. 0) is an error, not the default.
function clampInt(v, def, label = 'Value') {
  const n = parseInt(v, 10);
  if (isNaN(n)) return def;
  if (n < 1) throw new Error(`${label} must be at least 1 (got ${n})`);
  return n;
}
function parseByteParam(v, def) {
  if (v == null || v === '') return def;
  if (typeof v === 'number') return v & 0xff;
  let s = String(v).trim().toLowerCase();
  if (s.startsWith('0x')) s = s.slice(2);
  const n = parseInt(s, 16);
  return isNaN(n) ? def : (n & 0xff);
}
function parseIntList(v) {
  return String(v == null ? '' : v)
    .split(/[\s,;]+/).map((x) => x.trim()).filter((x) => x.length > 0)
    .map((x) => parseInt(x, 10)).filter((x) => !isNaN(x));
}
function parseByteList(v) {
  return String(v == null ? '' : v)
    .split(/[\s,;]+/).map((x) => x.trim().toLowerCase()).filter((x) => x.length > 0)
    .map((x) => parseInt(x.startsWith('0x') ? x.slice(2) : x, 16) & 0xff);
}

// ===== SPN: generic S-box generator ======================================
// Build a 256-byte S-box from an irreducible polynomial + an affine transform.
// affineMatrix is a byte whose set bits r select the rotl(b,r) terms XORed
// together (AES uses 0x1f = terms 0,1,2,3,4); affineConst is the XOR constant
// (AES 0x63). With (0x11b, 0x1f, 0x63) this reproduces the AES S-box exactly.
export function sbox_generate(input, polynomial, affineMatrix, affineConst) {
  const poly = parsePoly(polynomial);
  const m = parseByteParam(affineMatrix, 0x1f);
  const c = parseByteParam(affineConst, 0x63);
  const out = new Uint8Array(256);
  for (let a = 0; a < 256; a++) {
    const b = gfInvByte(a, poly);
    let s = c;
    for (let r = 0; r < 8; r++) if ((m >> r) & 1) s ^= rotl8(b, r);
    out[a] = s & 0xff;
  }
  return bytesToHex(out);
}

// ===== SPN: generic ShiftRows ============================================
function shiftRowsCore(input, stateRows, stateCols, offsets, direction) {
  const rows = clampInt(stateRows, 4, 'Rows');
  const cols = clampInt(stateCols, 4, 'Columns');
  const s = hexToBytes(input);
  if (s.length !== rows * cols) {
    throw new Error(`shift_rows state must be ${rows * cols} bytes (${rows}x${cols}), got ${s.length}`);
  }
  const list = parseIntList(offsets);
  const off = [];
  for (let r = 0; r < rows; r++) off.push(Number.isFinite(list[r]) ? list[r] : 0);
  const left = String(direction || 'left').toLowerCase() !== 'right';
  const out = new Uint8Array(s.length);
  for (let r = 0; r < rows; r++) {
    const shift = ((off[r] % cols) + cols) % cols;
    for (let c = 0; c < cols; c++) {
      const srcCol = ((((left ? c + shift : c - shift) % cols) + cols) % cols);
      out[rows * c + r] = s[rows * srcCol + r];
    }
  }
  return bytesToHex(out);
}
export function shift_rows(input, stateRows, stateCols, offsets, direction) {
  return shiftRowsCore(input, stateRows, stateCols, offsets, direction);
}
export function shift_rows_inverse(input, stateRows, stateCols, offsets, direction) {
  const left = String(direction || 'left').toLowerCase() !== 'right';
  return shiftRowsCore(input, stateRows, stateCols, offsets, left ? 'right' : 'left');
}

// ===== SPN: generic MixColumns (circulant GF(2^8) matrix) ================
function circulant(coeffs, rows) {
  const M = [];
  for (let i = 0; i < rows; i++) {
    const row = [];
    for (let j = 0; j < rows; j++) row.push(coeffs[(((j - i) % rows) + rows) % rows]);
    M.push(row);
  }
  return M;
}
function applyGfMatrix(input, M, rows, cols, poly) {
  const s = hexToBytes(input);
  if (s.length !== rows * cols) {
    throw new Error(`mix_columns state must be ${rows * cols} bytes (${rows}x${cols}), got ${s.length}`);
  }
  const out = new Uint8Array(s.length);
  for (let c = 0; c < cols; c++) {
    for (let i = 0; i < rows; i++) {
      let acc = 0;
      for (let j = 0; j < rows; j++) acc ^= gfMulByte(M[i][j], s[rows * c + j], poly);
      out[rows * c + i] = acc & 0xff;
    }
  }
  return bytesToHex(out);
}
function gfMatInverse(M, rows, poly) {
  const A = M.map((row, i) => row.concat(Array.from({ length: rows }, (_, j) => (i === j ? 1 : 0))));
  for (let col = 0; col < rows; col++) {
    let piv = -1;
    for (let r = col; r < rows; r++) { if (A[r][col] !== 0) { piv = r; break; } }
    if (piv < 0) throw new Error('mix_columns_inverse: matrix is singular (not invertible in this field)');
    [A[col], A[piv]] = [A[piv], A[col]];
    const inv = gfInvByte(A[col][col], poly);
    for (let j = 0; j < 2 * rows; j++) A[col][j] = gfMulByte(A[col][j], inv, poly);
    for (let r = 0; r < rows; r++) {
      if (r === col) continue;
      const f = A[r][col];
      if (f === 0) continue;
      for (let j = 0; j < 2 * rows; j++) A[r][j] ^= gfMulByte(f, A[col][j], poly);
    }
  }
  return A.map((row) => row.slice(rows));
}
function mixCoeffs(matrix, rows) {
  let arr = parseByteList(matrix);
  if (arr.length === 0) arr = [0x02, 0x03, 0x01, 0x01];
  const out = [];
  for (let i = 0; i < rows; i++) out.push(arr[i % arr.length]);
  return out;
}
export function mix_columns(input, matrix, polynomial, stateRows, stateCols) {
  const rows = clampInt(stateRows, 4, 'Rows');
  const cols = clampInt(stateCols, 4, 'Columns');
  const poly = parsePoly(polynomial);
  const M = circulant(mixCoeffs(matrix, rows), rows);
  return applyGfMatrix(input, M, rows, cols, poly);
}
export function mix_columns_inverse(input, matrix, polynomial, stateRows, stateCols) {
  const rows = clampInt(stateRows, 4, 'Rows');
  const cols = clampInt(stateCols, 4, 'Columns');
  const poly = parsePoly(polynomial);
  const M = circulant(mixCoeffs(matrix, rows), rows);
  return applyGfMatrix(input, gfMatInverse(M, rows, poly), rows, cols, poly);
}

// ===== SPN: generic linear layer over GF(2) (bit-matrix) =================
function parseBitMatrix(bitMatrix) {
  return String(bitMatrix == null ? '' : bitMatrix)
    .split(/[;\n]+/).map((r) => r.replace(/[^01]/g, '')).filter((r) => r.length > 0)
    .map((r) => r.split('').map((ch) => (ch === '1' ? 1 : 0)));
}
function gf2MatInverse(M, n) {
  const A = M.map((row, i) => row.concat(Array.from({ length: n }, (_, j) => (i === j ? 1 : 0))));
  for (let col = 0; col < n; col++) {
    let piv = -1;
    for (let r = col; r < n; r++) { if (A[r][col] === 1) { piv = r; break; } }
    if (piv < 0) throw new Error('linear_layer_inverse: bit-matrix is singular (not invertible)');
    [A[col], A[piv]] = [A[piv], A[col]];
    for (let r = 0; r < n; r++) {
      if (r === col || A[r][col] === 0) continue;
      for (let j = 0; j < 2 * n; j++) A[r][j] ^= A[col][j];
    }
  }
  return A.map((row) => row.slice(n));
}
function applyBitMatrix(input, M) {
  const n = M.length;
  if (n === 0) throw new Error('linear_layer: empty bit-matrix');
  if (M.some((r) => r.length !== n)) throw new Error('linear_layer: bit-matrix must be square');
  const bits = bytesToBitArray(hexToBytes(input));
  if (bits.length < n) throw new Error(`linear_layer: input has ${bits.length} bits, matrix needs ${n}`);
  const out = new Uint8Array(n);
  for (let i = 0; i < n; i++) {
    let acc = 0;
    for (let j = 0; j < n; j++) acc ^= (M[i][j] & bits[j]);
    out[i] = acc & 1;
  }
  return bytesToHex(bitArrayToBytes(out));
}
export function linear_layer(input, bitMatrix) {
  return applyBitMatrix(input, parseBitMatrix(bitMatrix));
}
export function linear_layer_inverse(input, bitMatrix) {
  const M = parseBitMatrix(bitMatrix);
  return applyBitMatrix(input, gf2MatInverse(M, M.length));
}

// ===== Feistel: swap halves ==============================================
export function swap_halves(input) {
  const a = hexToBytes(input);
  if (a.length % 2 !== 0) throw new Error('swap_halves needs an even number of bytes');
  const h = a.length / 2;
  const out = new Uint8Array(a.length);
  out.set(a.slice(h), 0);
  out.set(a.slice(0, h), h);
  return bytesToHex(out);
}

// ===== ARX: modular add / subtract per word ==============================
function arxWords(input, operandB, wordSize, endian, sub) {
  const ws = [8, 16, 32, 64].includes(parseInt(wordSize, 10)) ? parseInt(wordSize, 10) : 32;
  const bpw = ws / 8;
  const little = String(endian || 'little').toLowerCase().startsWith('l');
  const a = hexToBytes(input);
  const bRaw = hexToBytes(operandB);
  const b = a.length ? new Uint8Array(a.length) : new Uint8Array(0);
  for (let i = 0; i < b.length; i++) b[i] = bRaw.length ? bRaw[i % bRaw.length] : 0;
  const out = new Uint8Array(a.length);
  const readWord = (buf, off, wlen) => {
    let v = 0n;
    if (little) { for (let k = wlen - 1; k >= 0; k--) v = (v << 8n) | BigInt(buf[off + k]); }
    else { for (let k = 0; k < wlen; k++) v = (v << 8n) | BigInt(buf[off + k]); }
    return v;
  };
  const writeWord = (buf, off, val, wlen) => {
    let v = val;
    if (little) { for (let k = 0; k < wlen; k++) { buf[off + k] = Number(v & 0xffn); v >>= 8n; } }
    else { for (let k = wlen - 1; k >= 0; k--) { buf[off + k] = Number(v & 0xffn); v >>= 8n; } }
  };
  for (let off = 0; off < a.length; off += bpw) {
    const wlen = Math.min(bpw, a.length - off);
    const mask = (1n << BigInt(wlen * 8)) - 1n;
    const av = readWord(a, off, wlen);
    const bv = readWord(b, off, wlen);
    const res = sub ? (((av - bv) % (mask + 1n)) + (mask + 1n)) & mask : (av + bv) & mask;
    writeWord(out, off, res, wlen);
  }
  return bytesToHex(out);
}
export function add_mod(input, operandB, wordSize, endian) {
  return arxWords(input, operandB, wordSize, endian, false);
}
export function sub_mod(input, operandB, wordSize, endian) {
  return arxWords(input, operandB, wordSize, endian, true);
}

// ===== Key schedule: round constant + byte rotation ======================
// Generic AES-style Rcon byte: rc[1]=1, rc[i]=xtime(rc[i-1]) in GF(2^8).
export function round_constant(input, rconIndex, polynomial) {
  const poly = parsePoly(polynomial);
  let i = parseInt(rconIndex, 10);
  if (isNaN(i)) i = 1;
  if (i < 1) throw new Error(`Rcon index must be at least 1 (got ${i})`);
  let rc = 1;
  for (let k = 1; k < i; k++) rc = gfMulByte(rc, 2, poly);
  return rc.toString(16).padStart(2, '0');
}
export function rotate_bytes_left(input, rotateAmount) {
  const a = hexToBytes(input);
  if (a.length === 0) return '';
  let amt = parseInt(rotateAmount, 10);
  if (isNaN(amt)) amt = 1; // default 1 when the amount is empty
  amt = ((amt % a.length) + a.length) % a.length;
  const out = new Uint8Array(a.length);
  for (let i = 0; i < a.length; i++) out[i] = a[(i + amt) % a.length];
  return bytesToHex(out);
}
export function rotate_bytes_right(input, rotateAmount) {
  const a = hexToBytes(input);
  if (a.length === 0) return '';
  let amt = parseInt(rotateAmount, 10);
  if (isNaN(amt)) amt = 1; // default 1 when the amount is empty
  amt = ((amt % a.length) + a.length) % a.length;
  const out = new Uint8Array(a.length);
  for (let i = 0; i < a.length; i++) out[i] = a[(i - amt + a.length) % a.length];
  return bytesToHex(out);
}

// ===== Stream: Fibonacci LFSR clock (one-way keystream/state generator) ===
export function lfsr_step(input, lfsrTaps, lfsrWidth) {
  const width = clampInt(lfsrWidth, 8, 'LFSR width');
  let taps = parseIntList(lfsrTaps);
  if (taps.length === 0) taps = [width - 1, 0];
  const a = hexToBytes(input);
  let state = 0n;
  for (let i = 0; i < a.length; i++) state = (state << 8n) | BigInt(a[i]);
  const mask = (1n << BigInt(width)) - 1n;
  state &= mask;
  let fb = 0n;
  for (const t of taps) if (t >= 0 && t < width) fb ^= (state >> BigInt(t)) & 1n;
  state = ((state << 1n) | fb) & mask;
  const nbytes = Math.ceil(width / 8);
  const out = new Uint8Array(nbytes);
  let v = state;
  for (let k = nbytes - 1; k >= 0; k--) { out[k] = Number(v & 0xffn); v >>= 8n; }
  return bytesToHex(out);
}

// --- byte-level S-box ops ------------------------------------------------
export function aes_sbox(input) {
  const a = hexToBytes(input);
  const out = new Uint8Array(a.length);
  for (let i = 0; i < a.length; i++) out[i] = SBOX[a[i]];
  return bytesToHex(out);
}

export function aes_inv_sbox(input) {
  const a = hexToBytes(input);
  const out = new Uint8Array(a.length);
  for (let i = 0; i < a.length; i++) out[i] = INV_SBOX[a[i]];
  return bytesToHex(out);
}

function requireState(bytes) {
  if (bytes.length !== 16) {
    throw new Error(`AES state must be exactly 16 bytes (32 hex chars), got ${bytes.length}`);
  }
}

// --- SubBytes (whole 16-byte state) --------------------------------------
// The AES round steps are now PRESETS: each delegates to a generic block with
// AES parameters, so their output is byte-for-byte identical to standalone AES
// while proving the generic kit reconstructs AES.
export function aes_subbytes(input) {
  requireState(hexToBytes(input));
  return sub_bytes(input, AES_SBOX_HEX); // generic byte substitution, AES S-box
}

export function aes_inv_subbytes(input) {
  requireState(hexToBytes(input));
  return inv_sub_bytes(input, AES_SBOX_HEX);
}

// AES ShiftRows = generic shift_rows on a 4x4 state with offsets 0,1,2,3.
export function aes_shiftrows(input) {
  return shiftRowsCore(input, 4, 4, '0,1,2,3', 'left');
}
export function aes_inv_shiftrows(input) {
  return shiftRowsCore(input, 4, 4, '0,1,2,3', 'right');
}

// AES MixColumns = generic mix_columns with the AES MDS matrix + field.
export function aes_mixcolumns(input) {
  return mix_columns(input, '02,03,01,01', '0x11b', 4, 4);
}
export function aes_inv_mixcolumns(input) {
  return mix_columns_inverse(input, '02,03,01,01', '0x11b', 4, 4);
}

// AES AddRoundKey = generic xor_blocks(state, roundKey).
export function aes_addroundkey(input, roundKey) {
  return xor_blocks(input, roundKey);
}

// --- Key expansion -------------------------------------------------------
function subWord(w) {
  return [SBOX[w[0]], SBOX[w[1]], SBOX[w[2]], SBOX[w[3]]];
}
function rotWord(w) {
  return [w[1], w[2], w[3], w[0]];
}

// Returns the full expanded key as a flat Uint8Array (16*(Nr+1) bytes).
export function expandKeyBytes(keyBytes) {
  const Nk = keyBytes.length / 4;
  if (![4, 6, 8].includes(Nk)) {
    throw new Error(`AES key must be 16, 24 or 32 bytes, got ${keyBytes.length}`);
  }
  const Nr = Nk + 6;
  const totalWords = 4 * (Nr + 1);
  const w = [];
  for (let i = 0; i < Nk; i++) {
    w.push([keyBytes[4 * i], keyBytes[4 * i + 1], keyBytes[4 * i + 2], keyBytes[4 * i + 3]]);
  }
  // Rcon: rc[1]=1, rc[j] = xtime(rc[j-1]) in GF(2^8).
  let rcon = 1;
  for (let i = Nk; i < totalWords; i++) {
    let temp = w[i - 1].slice();
    if (i % Nk === 0) {
      temp = subWord(rotWord(temp));
      temp[0] ^= rcon;
      rcon = gfMulByte(rcon, 2);
    } else if (Nk > 6 && i % Nk === 4) {
      temp = subWord(temp);
    }
    const prev = w[i - Nk];
    w.push([prev[0] ^ temp[0], prev[1] ^ temp[1], prev[2] ^ temp[2], prev[3] ^ temp[3]]);
  }
  const out = new Uint8Array(totalWords * 4);
  for (let i = 0; i < totalWords; i++) {
    out[4 * i] = w[i][0];
    out[4 * i + 1] = w[i][1];
    out[4 * i + 2] = w[i][2];
    out[4 * i + 3] = w[i][3];
  }
  return out;
}

export function aes_key_expansion(input) {
  const key = hexToBytes(input);
  return bytesToHex(expandKeyBytes(key));
}

// Slice round key N (16 bytes) from an expanded-key hex string. Lets a graph
// wire key_expansion -> round-key port of each addroundkey node.
export function aes_round_key(input, roundIndex) {
  const expanded = hexToBytes(input);
  const idx = parseInt(roundIndex, 10) || 0;
  const start = idx * 16;
  if (start + 16 > expanded.length) {
    throw new Error(`Round key ${idx} out of range for expanded key of ${expanded.length} bytes`);
  }
  return bytesToHex(expanded.slice(start, start + 16));
}

// --- Full block encrypt/decrypt composed from the primitives -------------
export function aes_block_encrypt_from_primitives(input, aesKey) {
  const stateBytes = hexToBytes(input);
  requireState(stateBytes);
  const keyBytes = hexToBytes(aesKey);
  const Nr = keyBytes.length / 4 + 6;
  const expanded = expandKeyBytes(keyBytes);
  const rk = (n) => bytesToHex(expanded.slice(n * 16, n * 16 + 16));

  let state = bytesToHex(stateBytes);
  state = aes_addroundkey(state, rk(0));
  for (let round = 1; round < Nr; round++) {
    state = aes_subbytes(state);
    state = aes_shiftrows(state);
    state = aes_mixcolumns(state);
    state = aes_addroundkey(state, rk(round));
  }
  state = aes_subbytes(state);
  state = aes_shiftrows(state);
  state = aes_addroundkey(state, rk(Nr));
  return state;
}

export function aes_block_decrypt_from_primitives(input, aesKey) {
  const stateBytes = hexToBytes(input);
  requireState(stateBytes);
  const keyBytes = hexToBytes(aesKey);
  const Nr = keyBytes.length / 4 + 6;
  const expanded = expandKeyBytes(keyBytes);
  const rk = (n) => bytesToHex(expanded.slice(n * 16, n * 16 + 16));

  let state = bytesToHex(stateBytes);
  state = aes_addroundkey(state, rk(Nr));
  for (let round = Nr - 1; round >= 1; round--) {
    state = aes_inv_shiftrows(state);
    state = aes_inv_subbytes(state);
    state = aes_addroundkey(state, rk(round));
    state = aes_inv_mixcolumns(state);
  }
  state = aes_inv_shiftrows(state);
  state = aes_inv_subbytes(state);
  state = aes_addroundkey(state, rk(0));
  return state;
}

// --- Generic composable primitives ---------------------------------------

// Parse a 256-entry S-box table (512 hex chars). Returns Uint8Array(256).
function parseSboxTable(table) {
  const bytes = hexToBytes(table);
  if (bytes.length !== 256) {
    throw new Error(`Custom S-box must be exactly 256 bytes (512 hex chars), got ${bytes.length}`);
  }
  return bytes;
}

export function sub_bytes(input, sboxTable) {
  const box = parseSboxTable(sboxTable);
  const a = hexToBytes(input);
  const out = new Uint8Array(a.length);
  for (let i = 0; i < a.length; i++) out[i] = box[a[i]];
  return bytesToHex(out);
}

export function inv_sub_bytes(input, sboxTable) {
  const box = parseSboxTable(sboxTable);
  const inv = new Uint8Array(256);
  for (let i = 0; i < 256; i++) inv[box[i]] = i;
  const a = hexToBytes(input);
  const out = new Uint8Array(a.length);
  for (let i = 0; i < a.length; i++) out[i] = inv[a[i]];
  return bytesToHex(out);
}

// Parse a permutation/index table: whitespace- or comma-separated integers.
function parseTable(table) {
  return String(table == null ? '' : table)
    .split(/[\s,]+/)
    .map((x) => x.trim())
    .filter((x) => x.length > 0)
    .map((x) => parseInt(x, 10));
}

function invertPermutation(perm, n) {
  const inv = new Array(n).fill(0);
  for (let i = 0; i < n; i++) inv[perm[i]] = i;
  return inv;
}

export function permute_bytes(input, permTable) {
  const a = hexToBytes(input);
  const perm = parseTable(permTable);
  if (perm.length === 0) return bytesToHex(a);
  const out = new Uint8Array(perm.length);
  for (let i = 0; i < perm.length; i++) {
    const src = perm[i];
    if (src < 0 || src >= a.length) throw new Error(`permute_bytes index ${src} out of range`);
    out[i] = a[src];
  }
  return bytesToHex(out);
}

export function permute_bytes_inverse(input, permTable) {
  const a = hexToBytes(input);
  const perm = parseTable(permTable);
  if (perm.length === 0) return bytesToHex(a);
  if (perm.length !== a.length) {
    throw new Error('permute_bytes_inverse needs a permutation the same length as the input');
  }
  const inv = invertPermutation(perm, perm.length);
  const out = new Uint8Array(perm.length);
  for (let i = 0; i < perm.length; i++) out[i] = a[inv[i]];
  return bytesToHex(out);
}

// Bit helpers (MSB-first within each byte).
function bytesToBitArray(bytes) {
  const bits = new Uint8Array(bytes.length * 8);
  for (let i = 0; i < bytes.length; i++) {
    for (let b = 0; b < 8; b++) bits[i * 8 + b] = (bytes[i] >> (7 - b)) & 1;
  }
  return bits;
}
function bitArrayToBytes(bits) {
  const out = new Uint8Array(Math.ceil(bits.length / 8));
  for (let i = 0; i < bits.length; i++) {
    if (bits[i]) out[i >> 3] |= 1 << (7 - (i & 7));
  }
  return out;
}

export function permute_bits(input, permTable) {
  const bits = bytesToBitArray(hexToBytes(input));
  const perm = parseTable(permTable);
  if (perm.length === 0) return cleanHex(input).toLowerCase();
  const out = new Uint8Array(perm.length);
  for (let i = 0; i < perm.length; i++) {
    const src = perm[i];
    if (src < 0 || src >= bits.length) throw new Error(`permute_bits index ${src} out of range`);
    out[i] = bits[src];
  }
  return bytesToHex(bitArrayToBytes(out));
}

export function permute_bits_inverse(input, permTable) {
  const bits = bytesToBitArray(hexToBytes(input));
  const perm = parseTable(permTable);
  if (perm.length === 0) return cleanHex(input).toLowerCase();
  if (perm.length !== bits.length) {
    throw new Error('permute_bits_inverse needs a permutation the same length as the input bits');
  }
  const inv = invertPermutation(perm, perm.length);
  const out = new Uint8Array(perm.length);
  for (let i = 0; i < perm.length; i++) out[i] = bits[inv[i]];
  return bytesToHex(bitArrayToBytes(out));
}

// General (possibly expanding/compressing) bit permutation box: output bit i =
// input bit perm[i]. Indices are 0-based (like permute_bits). May duplicate or
// drop bits, so it is not required to be invertible. To use a classic 1-based
// table (DES E/P/PC tables) subtract 1 from each entry first.
export function p_box(input, permTable) {
  const bits = bytesToBitArray(hexToBytes(input));
  const perm = parseTable(permTable);
  if (perm.length === 0) return cleanHex(input).toLowerCase();
  const out = new Uint8Array(perm.length);
  for (let i = 0; i < perm.length; i++) {
    const src = perm[i];
    if (src < 0 || src >= bits.length) throw new Error(`p_box index ${perm[i]} out of range`);
    out[i] = bits[src];
  }
  return bytesToHex(bitArrayToBytes(out));
}

// XOR two equal-ish hex blocks (operandB repeats over the input). Self-inverse.
export function xor_blocks(input, operandB) {
  const a = hexToBytes(input);
  const b = hexToBytes(operandB);
  if (b.length === 0) return bytesToHex(a);
  const out = new Uint8Array(a.length);
  for (let i = 0; i < a.length; i++) out[i] = a[i] ^ b[i % b.length];
  return bytesToHex(out);
}

// Inner F-function for a Feistel round.
function feistelF(half, keyBytes, kind) {
  const out = new Uint8Array(half.length);
  if (kind === 'addmod') {
    for (let i = 0; i < half.length; i++) {
      out[i] = (half[i] + (keyBytes.length ? keyBytes[i % keyBytes.length] : 0)) & 0xff;
    }
  } else if (kind === 'sbox') {
    for (let i = 0; i < half.length; i++) {
      const mixed = half[i] ^ (keyBytes.length ? keyBytes[i % keyBytes.length] : 0);
      out[i] = SBOX[mixed];
    }
  } else { // xor (default)
    for (let i = 0; i < half.length; i++) {
      out[i] = half[i] ^ (keyBytes.length ? keyBytes[i % keyBytes.length] : 0);
    }
  }
  return out;
}

// One Feistel round: (L,R) -> (R, L xor F(R,K)).
export function feistel_round(input, roundKey, feistelFunc) {
  const a = hexToBytes(input);
  if (a.length % 2 !== 0) throw new Error('feistel_round needs an even number of bytes');
  const h = a.length / 2;
  const L = a.slice(0, h);
  const R = a.slice(h);
  const f = feistelF(R, hexToBytes(roundKey), feistelFunc || 'xor');
  const newR = new Uint8Array(h);
  for (let i = 0; i < h; i++) newR[i] = L[i] ^ f[i];
  const out = new Uint8Array(a.length);
  out.set(R, 0);
  out.set(newR, h);
  return bytesToHex(out);
}

// Inverse round: (L',R') -> (R' xor F(L',K), L').
export function feistel_round_inverse(input, roundKey, feistelFunc) {
  const a = hexToBytes(input);
  if (a.length % 2 !== 0) throw new Error('feistel_round_inverse needs an even number of bytes');
  const h = a.length / 2;
  const Lp = a.slice(0, h); // == old R
  const Rp = a.slice(h); // == old L xor F(old R)
  const f = feistelF(Lp, hexToBytes(roundKey), feistelFunc || 'xor');
  const oldL = new Uint8Array(h);
  for (let i = 0; i < h; i++) oldL[i] = Rp[i] ^ f[i];
  const out = new Uint8Array(a.length);
  out.set(oldL, 0);
  out.set(Lp, h);
  return bytesToHex(out);
}

// Split into fixed-size blocks, space-separated hex. join_blocks reverses it.
export function split_blocks(input, splitBlockSize) {
  const a = hexToBytes(input);
  let size = parseInt(splitBlockSize, 10);
  if (isNaN(size)) size = 16;
  if (size < 1) throw new Error(`Block size must be at least 1 (got ${size})`);
  const parts = [];
  for (let i = 0; i < a.length; i += size) {
    parts.push(bytesToHex(a.slice(i, i + size)));
  }
  return parts.join(' ');
}

export function join_blocks(input) {
  return cleanHex(input).toLowerCase();
}

// --- Padding schemes -----------------------------------------------------
// Empty -> def; an explicit size outside 1..255 is an error, not the default.
function parseBlockSize(v, def = 16) {
  const n = parseInt(v, 10);
  if (isNaN(n)) return def;
  if (n < 1 || n > 255) throw new Error(`Block size must be between 1 and 255 (got ${n})`);
  return n;
}

export function pad_pkcs7(input, padBlockSize) {
  const bs = parseBlockSize(padBlockSize);
  const a = hexToBytes(input);
  const padLen = bs - (a.length % bs); // always 1..bs
  const out = new Uint8Array(a.length + padLen);
  out.set(a, 0);
  out.fill(padLen, a.length);
  return bytesToHex(out);
}

export function unpad_pkcs7(input, padBlockSize) {
  const bs = parseBlockSize(padBlockSize);
  const a = hexToBytes(input);
  if (a.length === 0 || a.length % bs !== 0) throw new Error('unpad_pkcs7: input not block-aligned');
  const padLen = a[a.length - 1];
  if (padLen < 1 || padLen > bs || padLen > a.length) throw new Error('unpad_pkcs7: invalid padding');
  for (let i = a.length - padLen; i < a.length; i++) {
    if (a[i] !== padLen) throw new Error('unpad_pkcs7: corrupt padding');
  }
  return bytesToHex(a.slice(0, a.length - padLen));
}

export function pad_iso7816(input, padBlockSize) {
  const bs = parseBlockSize(padBlockSize);
  const a = hexToBytes(input);
  const padLen = bs - (a.length % bs);
  const out = new Uint8Array(a.length + padLen);
  out.set(a, 0);
  out[a.length] = 0x80; // remaining bytes already 0
  return bytesToHex(out);
}

export function unpad_iso7816(input) {
  const a = hexToBytes(input);
  let i = a.length - 1;
  while (i >= 0 && a[i] === 0x00) i--;
  if (i < 0 || a[i] !== 0x80) throw new Error('unpad_iso7816: missing 0x80 marker');
  return bytesToHex(a.slice(0, i));
}

export function pad_zero(input, padBlockSize) {
  const bs = parseBlockSize(padBlockSize);
  const a = hexToBytes(input);
  if (a.length % bs === 0) return bytesToHex(a);
  const padLen = bs - (a.length % bs);
  const out = new Uint8Array(a.length + padLen);
  out.set(a, 0);
  return bytesToHex(out);
}

export function unpad_zero(input) {
  const a = hexToBytes(input);
  let end = a.length;
  while (end > 0 && a[end - 1] === 0x00) end--;
  return bytesToHex(a.slice(0, end));
}

export function pad_ansix923(input, padBlockSize) {
  const bs = parseBlockSize(padBlockSize);
  const a = hexToBytes(input);
  const padLen = bs - (a.length % bs);
  const out = new Uint8Array(a.length + padLen);
  out.set(a, 0);
  out[out.length - 1] = padLen; // middle bytes stay 0
  return bytesToHex(out);
}

export function unpad_ansix923(input, padBlockSize) {
  const bs = parseBlockSize(padBlockSize);
  const a = hexToBytes(input);
  if (a.length === 0 || a.length % bs !== 0) throw new Error('unpad_ansix923: input not block-aligned');
  const padLen = a[a.length - 1];
  if (padLen < 1 || padLen > bs || padLen > a.length) throw new Error('unpad_ansix923: invalid padding');
  for (let i = a.length - padLen; i < a.length - 1; i++) {
    if (a[i] !== 0x00) throw new Error('unpad_ansix923: corrupt padding');
  }
  return bytesToHex(a.slice(0, a.length - padLen));
}
