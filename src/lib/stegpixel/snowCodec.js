// Whitespace / colour-map stego codec shared by the trailing-whitespace (3 bits per space run)
// and the GIF palette-permutation formats: English-tuned Huffman table, ICE block cipher
// (64-bit block, variable level) in 1-bit CFB mode, password packing (7 bits per char).

/** Huffman codes for byte values 0..255 (table published with the reference C sources). */
export const HUFF_CODES = ["010011101110011001000","010011101110011001001","010011101110011001010","010011101110011001011","010011101110011001100","010011101110011001101","010011101110011001110","010011101110011001111","101100010101","0100100","101101","010011101110011010000","0100111011100111","010011101110011010001","010011101110011010010","010011101110011010011","010011101110011010100","010011101110011010101","010011101110011010110","010011101110011010111","010011101110011011000","010011101110011011001","010011101110011011010","010011101110011011011","010011101110011011100","010011101110011011101","010011101110011011110","010011101110001","010011101110011011111","01001110111000000000","01001110111000000001","01001110111000000010","111","0100101000","101100100","10111111111","101111010010","1011000101000","0010100010101","00101011","101111110","00100011","010010101","101111010011","1010110","10111110","101000","101111001","0010000","01001011","101100101","001010101","001010011","1011110111","1011001100","0100101001","1010011001","001010000","101111000","10111111110","01001110110","10100101010","10111101000","1010010100","0010100011","01001111","1011110110","101100011","101001101","00100010","001010010","1011000000","1011001101","0111000","10110000011","10110001011","001010100","101100111","101001011","101100001","010011100","1010011110001","101001110","10100100","10101110","1011110101","10100111101","1011000100","10110000010","0100111010","010011101111","101001111001","001010001011","101001010111","1011000101001","10111111100","00101000100","0101","001001","110110","01000","1100","101010","011101","10001","0011","1010011111","0100110","01111","101110","0001","0110","100001","10111111101","11010","0000","1001","110111","0111001","001011","10101111","100000","1010011000","1010011110000","101001010110","0100111011101","0010100010100","01001110111000000011","010011101110000001000","010011101110000001001","010011101110000001010","010011101110000001011","010011101110000001100","010011101110000001101","010011101110000001110","010011101110000001111","010011101110000010000","010011101110000010001","010011101110000010010","010011101110000010011","010011101110000010100","010011101110000010101","010011101110000010110","010011101110000010111","010011101110000011000","010011101110000011001","010011101110000011010","010011101110000011011","010011101110000011100","010011101110000011101","010011101110000011110","010011101110000011111","010011101110000100000","010011101110000100001","010011101110000100010","010011101110000100011","010011101110000100100","010011101110000100101","010011101110000100110","010011101110000100111","010011101110000101000","010011101110000101001","010011101110000101010","010011101110000101011","010011101110000101100","010011101110000101101","010011101110000101110","010011101110000101111","010011101110000110000","010011101110000110001","010011101110000110010","010011101110000110011","010011101110000110100","010011101110000110101","010011101110000110110","010011101110000110111","010011101110000111000","010011101110000111001","010011101110000111010","010011101110000111011","010011101110000111100","010011101110000111101","010011101110000111110","010011101110000111111","010011101110010000000","010011101110010000001","010011101110010000010","010011101110010000011","010011101110010000100","010011101110010000101","010011101110010000110","010011101110010000111","010011101110010001000","010011101110010001001","010011101110010001010","010011101110010001011","010011101110010001100","010011101110010001101","010011101110010001110","010011101110010001111","010011101110010010000","010011101110010010001","010011101110010010010","010011101110010010011","010011101110010010100","010011101110010010101","010011101110010010110","010011101110010010111","010011101110010011000","010011101110010011001","010011101110010011010","010011101110010011011","010011101110010011100","010011101110010011101","010011101110010011110","010011101110010011111","010011101110010100000","010011101110010100001","010011101110010100010","010011101110010100011","010011101110010100100","010011101110010100101","010011101110010100110","010011101110010100111","010011101110010101000","010011101110010101001","010011101110010101010","010011101110010101011","010011101110010101100","010011101110010101101","010011101110010101110","010011101110010101111","010011101110010110000","010011101110010110001","010011101110010110010","010011101110010110011","010011101110010110100","010011101110010110101","010011101110010110110","010011101110010110111","010011101110010111000","010011101110010111001","010011101110010111010","010011101110010111011","010011101110010111100","010011101110010111101","010011101110010111110","010011101110010111111","010011101110011000000","010011101110011000001","010011101110011000010","010011101110011000011","010011101110011000100","010011101110011000101","010011101110011000110","010011101110011000111"];

const HUFF_MAP = new Map(HUFF_CODES.map((c, i) => [c, i]));

// ---------------------------------------------------------------------------
// ICE
// ---------------------------------------------------------------------------
const SMOD = [[333, 313, 505, 369], [379, 375, 319, 391], [361, 445, 451, 397], [397, 425, 395, 505]];
const SXOR = [[0x83, 0x85, 0x9b, 0xcd], [0xcc, 0xa7, 0xad, 0x41], [0x4b, 0x2e, 0xd4, 0x33], [0xea, 0xcb, 0x2e, 0x04]];
const PBOX = [0x00000001, 0x00000080, 0x00000400, 0x00002000, 0x00080000, 0x00200000, 0x01000000, 0x40000000,
  0x00000008, 0x00000020, 0x00000100, 0x00004000, 0x00010000, 0x00800000, 0x04000000, 0x20000000,
  0x00000004, 0x00000010, 0x00000200, 0x00008000, 0x00020000, 0x00400000, 0x08000000, 0x10000000,
  0x00000002, 0x00000040, 0x00000800, 0x00001000, 0x00040000, 0x00100000, 0x02000000, 0x80000000];
const KEYROT = [0, 1, 2, 3, 2, 1, 3, 0, 1, 3, 2, 0, 3, 1, 0, 2];

function gfMult(a, b, m) { let r = 0; while (b) { if (b & 1) r ^= a; a <<= 1; b >>= 1; if (a >= 256) a ^= m; } return r; }
function gfExp7(b, m) { if (b === 0) return 0; let x = gfMult(b, b, m); x = gfMult(b, x, m); x = gfMult(x, x, m); return gfMult(b, x, m); }
function perm32(x) { let r = 0, i = 0; x >>>= 0; while (x) { if (x & 1) r |= PBOX[i]; i++; x >>>= 1; } return r >>> 0; }

let SBOX = null;
function initSboxes() {
  SBOX = [new Uint32Array(1024), new Uint32Array(1024), new Uint32Array(1024), new Uint32Array(1024)];
  for (let i = 0; i < 1024; i++) {
    const col = (i >> 1) & 0xff, row = (i & 1) | ((i & 0x200) >> 8);
    SBOX[0][i] = perm32(gfExp7(col ^ SXOR[0][row], SMOD[0][row]) * 16777216);
    SBOX[1][i] = perm32(gfExp7(col ^ SXOR[1][row], SMOD[1][row]) << 16);
    SBOX[2][i] = perm32(gfExp7(col ^ SXOR[2][row], SMOD[2][row]) << 8);
    SBOX[3][i] = perm32(gfExp7(col ^ SXOR[3][row], SMOD[3][row]));
  }
}

export class IceKey {
  constructor(level) {
    if (!SBOX) initSboxes();
    if (level < 1) { this.size = 1; this.rounds = 8; } else { this.size = level; this.rounds = level * 16; }
    this.sched = Array.from({ length: this.rounds }, () => new Uint32Array(3));
  }
  _build(kb, n, rotOff) {
    for (let i = 0; i < 8; i++) {
      const kr = KEYROT[rotOff + i];
      const isk = this.sched[n + i];
      isk[0] = isk[1] = isk[2] = 0;
      for (let j = 0; j < 15; j++) {
        for (let k = 0; k < 4; k++) {
          const idx = (kr + k) & 3;
          const bit = kb[idx] & 1;
          isk[j % 3] = ((isk[j % 3] << 1) | bit) >>> 0;
          kb[idx] = ((kb[idx] >> 1) | ((bit ^ 1) << 15)) & 0xffff;
        }
      }
    }
  }
  set(key) {
    if (this.rounds === 8) {
      const kb = new Uint16Array(4);
      for (let i = 0; i < 4; i++) kb[3 - i] = (key[i * 2] << 8) | key[i * 2 + 1];
      this._build(kb, 0, 0);
      return this;
    }
    for (let i = 0; i < this.size; i++) {
      const kb = new Uint16Array(4);
      for (let j = 0; j < 4; j++) kb[3 - j] = (key[i * 8 + j * 2] << 8) | key[i * 8 + j * 2 + 1];
      this._build(kb, i * 8, 0);
      this._build(kb, this.rounds - 8 - i * 8, 8);
    }
    return this;
  }
  _f(p, sk) {
    const tl = ((p >>> 16) & 0x3ff) | (((p >>> 14) | (p << 18)) & 0xffc00);
    const tr = (p & 0x3ff) | ((p << 2) & 0xffc00);
    let al = sk[2] & (tl ^ tr);
    let ar = al ^ tr;
    al ^= tl;
    al ^= sk[0];
    ar ^= sk[1];
    return (SBOX[0][al >>> 10] | SBOX[1][al & 0x3ff] | SBOX[2][ar >>> 10] | SBOX[3][ar & 0x3ff]) >>> 0;
  }
  encrypt(pt) {
    let l = ((pt[0] << 24) | (pt[1] << 16) | (pt[2] << 8) | pt[3]) >>> 0;
    let r = ((pt[4] << 24) | (pt[5] << 16) | (pt[6] << 8) | pt[7]) >>> 0;
    for (let i = 0; i < this.rounds; i += 2) { l = (l ^ this._f(r, this.sched[i])) >>> 0; r = (r ^ this._f(l, this.sched[i + 1])) >>> 0; }
    const out = new Uint8Array(8);
    for (let i = 0; i < 4; i++) { out[3 - i] = r & 0xff; out[7 - i] = l & 0xff; r >>>= 8; l >>>= 8; }
    return out;
  }
  decrypt(ct) {
    let l = ((ct[0] << 24) | (ct[1] << 16) | (ct[2] << 8) | ct[3]) >>> 0;
    let r = ((ct[4] << 24) | (ct[5] << 16) | (ct[6] << 8) | ct[7]) >>> 0;
    for (let i = this.rounds - 1; i > 0; i -= 2) { l = (l ^ this._f(r, this.sched[i])) >>> 0; r = (r ^ this._f(l, this.sched[i - 1])) >>> 0; }
    const out = new Uint8Array(8);
    for (let i = 0; i < 4; i++) { out[3 - i] = r & 0xff; out[7 - i] = l & 0xff; r >>>= 8; l >>>= 8; }
    return out;
  }
}

/** Password -> { key: IceKey, iv: Uint8Array(8) } as in the reference password_set(). Empty password gives level 1 with a zero key. */
export function passwordKey(passwd) {
  const chars = Array.from(String(passwd), (c) => c.charCodeAt(0) & 0xff);
  let level = Math.floor((chars.length * 7 + 63) / 64);
  if (level === 0) level = 1; else if (level > 128) level = 128;
  const ik = new IceKey(level);
  const buf = new Uint8Array(1025);
  let i = 0;
  for (const ch of chars) {
    const c = ch & 0x7f, idx = i >> 3, bit = i & 7;
    if (bit === 0) buf[idx] = (c << 1) & 0xff;
    else if (bit === 1) buf[idx] |= c;
    else { buf[idx] |= c >> (bit - 1); buf[idx + 1] = (c << (9 - bit)) & 0xff; }
    i += 7;
    if (i > 8184) break;
  }
  ik.set(buf);
  return { key: ik, iv: ik.encrypt(buf.subarray(0, 8)) };
}

/** 1-bit CFB decryptor: returns a function bit -> plain bit (state kept). */
export function cfbDecryptor(passwd) {
  const { key, iv } = passwordKey(passwd);
  const blk = iv.slice();
  return (bit) => {
    const out = key.encrypt(blk);
    const nbit = out[0] & 128 ? bit ^ 1 : bit;
    for (let i = 0; i < 8; i++) { blk[i] = (blk[i] << 1) & 0xff; if (i < 7 && (blk[i + 1] & 128)) blk[i] |= 1; }
    blk[7] |= bit;
    return nbit;
  };
}

/** 1-bit CFB encryptor (for fixtures/tests). */
export function cfbEncryptor(passwd) {
  const { key, iv } = passwordKey(passwd);
  const blk = iv.slice();
  return (bit) => {
    const out = key.encrypt(blk);
    if (out[0] & 128) bit ^= 1;
    for (let i = 0; i < 8; i++) { blk[i] = (blk[i] << 1) & 0xff; if (i < 7 && (blk[i + 1] & 128)) blk[i] |= 1; }
    blk[7] |= bit;
    return bit;
  };
}

/**
 * Decode a bit sequence through optional decryption and optional Huffman decompression.
 * Returns { bytes, residualBits, error }.
 */
export function decodeBitStream(bits, { password = null, compressed = false } = {}) {
  const dec = password != null && password !== '' ? cfbDecryptor(password) : null;
  const out = [];
  let ov = 0, oc = 0;
  let code = '';
  let error = null;
  const outBit = (b) => { ov = (ov << 1) | b; if (++oc === 8) { out.push(ov); ov = 0; oc = 0; } };
  for (const b0 of bits) {
    const b = dec ? dec(b0) : b0;
    if (!compressed) { outBit(b); continue; }
    code += b ? '1' : '0';
    const v = HUFF_MAP.get(code);
    if (v !== undefined) { for (let i = 0; i < 8; i++) outBit((v >> (7 - i)) & 1); code = ''; }
    if (code.length >= 255) { error = 'Huffman buffer overflow (data is not compressed with this table, or the password is wrong)'; break; }
  }
  return { bytes: Uint8Array.from(out), residualBits: compressed ? code.length : oc, error };
}

/** Huffman-compress bytes into bits (fixtures/tests). */
export function huffmanBits(bytes) { const bits = []; for (const v of bytes) for (const c of HUFF_CODES[v]) bits.push(c === '1' ? 1 : 0); return bits; }
