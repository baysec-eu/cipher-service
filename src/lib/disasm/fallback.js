/**
 * Pure-JS x86 / x86-64 length disassembler (fallback).
 *
 * Used only when the WebAssembly engine asset is missing or fails to load, so
 * the File Analyzer still produces something: correct instruction boundaries
 * (address + size + raw bytes) for the full one-byte and 0F two/three-byte
 * opcode space, plus a mnemonic for the common subset. It does NOT decode
 * operands; opStr is always empty and the mnemonic for rarer opcodes is a
 * coarse label. This is a length decoder, not a full disassembler.
 *
 * It covers legacy / REX prefixes, operand-size (0x66) and address-size (0x67)
 * prefixes, ModRM + SIB + displacement, and per-opcode immediates, for 16/32/64
 * bit modes.
 */

// immediate kinds: 0 none, b=1, w=2, z=opsize(2|4), v=opsize(2|4|8), o=addrsize moffs, p=far ptr, e=enter(3)
function opInfo(op, opsize, is64) {
  // returns { modrm, imm } where imm is a kind char, for a one-byte opcode
  // arithmetic block pattern for 00,08,10,18,20,28,30,38
  const hi = op & 0xf8, lo = op & 0x07;
  if ((hi === 0x00 || hi === 0x08 || hi === 0x10 || hi === 0x18 || hi === 0x20 || hi === 0x28 || hi === 0x30 || hi === 0x38) && lo < 6) {
    if (lo <= 3) return { modrm: true, imm: '0' };
    if (lo === 4) return { modrm: false, imm: 'b' };
    return { modrm: false, imm: 'z' }; // lo === 5
  }
  switch (op) {
    case 0x62: return { modrm: true, imm: '0' };
    case 0x63: return { modrm: true, imm: '0' };
    case 0x68: return { modrm: false, imm: 'z' };
    case 0x69: return { modrm: true, imm: 'z' };
    case 0x6a: return { modrm: false, imm: 'b' };
    case 0x6b: return { modrm: true, imm: 'b' };
    case 0x80: case 0x82: case 0x83: return { modrm: true, imm: 'b' };
    case 0x81: return { modrm: true, imm: 'z' };
    case 0x84: case 0x85: case 0x86: case 0x87: return { modrm: true, imm: '0' };
    case 0x88: case 0x89: case 0x8a: case 0x8b: case 0x8c: case 0x8d: case 0x8e: case 0x8f: return { modrm: true, imm: '0' };
    case 0xa0: case 0xa1: case 0xa2: case 0xa3: return { modrm: false, imm: 'o' };
    case 0xa8: return { modrm: false, imm: 'b' };
    case 0xa9: return { modrm: false, imm: 'z' };
    case 0xc0: case 0xc1: return { modrm: true, imm: 'b' };
    case 0xc2: return { modrm: false, imm: 'w' };
    case 0xc4: case 0xc5: return { modrm: true, imm: '0' };
    case 0xc6: return { modrm: true, imm: 'b' };
    case 0xc7: return { modrm: true, imm: 'z' };
    case 0xc8: return { modrm: false, imm: 'e' };
    case 0xca: return { modrm: false, imm: 'w' };
    case 0xcd: return { modrm: false, imm: 'b' };
    case 0xd0: case 0xd1: case 0xd2: case 0xd3: return { modrm: true, imm: '0' };
    case 0xd4: case 0xd5: return { modrm: false, imm: 'b' };
    case 0xd8: case 0xd9: case 0xda: case 0xdb: case 0xdc: case 0xdd: case 0xde: case 0xdf: return { modrm: true, imm: '0' };
    case 0xe0: case 0xe1: case 0xe2: case 0xe3: return { modrm: false, imm: 'b' };
    case 0xe4: case 0xe5: return { modrm: false, imm: 'b' };
    case 0xe6: case 0xe7: return { modrm: false, imm: 'b' };
    case 0xe8: case 0xe9: return { modrm: false, imm: 'z' };
    case 0xea: return { modrm: false, imm: 'p' };
    case 0xeb: return { modrm: false, imm: 'b' };
    case 0xf6: return { modrm: true, imm: 'grp3b' };
    case 0xf7: return { modrm: true, imm: 'grp3z' };
    case 0xfe: case 0xff: return { modrm: true, imm: '0' };
    case 0x70: case 0x71: case 0x72: case 0x73: case 0x74: case 0x75: case 0x76: case 0x77:
    case 0x78: case 0x79: case 0x7a: case 0x7b: case 0x7c: case 0x7d: case 0x7e: case 0x7f:
      return { modrm: false, imm: 'b' };
    case 0x9a: return { modrm: false, imm: 'p' };
    default:
      // B0-B7 mov r8,ib ; B8-BF mov r,iv
      if (op >= 0xb0 && op <= 0xb7) return { modrm: false, imm: 'b' };
      if (op >= 0xb8 && op <= 0xbf) return { modrm: false, imm: 'v' };
      return { modrm: false, imm: '0' };
  }
}

function op0FInfo(op) {
  // two-byte 0F opcodes
  if (op >= 0x80 && op <= 0x8f) return { modrm: false, imm: 'z', three: 0 };
  if (op === 0x38) return { modrm: true, imm: '0', three: 1 };   // 0F 38 xx
  if (op === 0x3a) return { modrm: true, imm: 'b', three: 1 };   // 0F 3A xx (+imm8)
  if (op === 0x0f) return { modrm: true, imm: 'b', three: 0 };   // 3DNow
  if (op === 0xba) return { modrm: true, imm: 'b', three: 0 };
  if (op === 0x70 || op === 0x71 || op === 0x72 || op === 0x73) return { modrm: true, imm: 'b', three: 0 };
  if (op === 0xc2 || op === 0xc4 || op === 0xc5 || op === 0xc6) return { modrm: true, imm: 'b', three: 0 };
  // no-modrm 0F opcodes
  const noModrm = new Set([0x05, 0x06, 0x07, 0x08, 0x09, 0x0b, 0x0e, 0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x37, 0x77, 0xa0, 0xa1, 0xa2, 0xa8, 0xa9, 0xaa]);
  if (noModrm.has(op)) return { modrm: false, imm: '0', three: 0 };
  if (op >= 0xc8 && op <= 0xcf) return { modrm: false, imm: '0', three: 0 }; // BSWAP
  // default: modrm, no immediate (covers the SSE/AVX legacy-encoded space)
  return { modrm: true, imm: '0', three: 0 };
}

const PREFIX = new Set([0xf0, 0xf2, 0xf3, 0x2e, 0x36, 0x3e, 0x26, 0x64, 0x65, 0x66, 0x67]);

// Common-subset mnemonics keyed by one-byte opcode (coarse; boundaries are exact).
function mnemonic1(op, modrmReg) {
  if (op >= 0x50 && op <= 0x57) return 'push';
  if (op >= 0x58 && op <= 0x5f) return 'pop';
  if (op >= 0x70 && op <= 0x7f) return 'j' + ['o', 'no', 'b', 'ae', 'e', 'ne', 'be', 'a', 's', 'ns', 'p', 'np', 'l', 'ge', 'le', 'g'][op - 0x70];
  if (op >= 0xb0 && op <= 0xbf) return 'mov';
  if (op >= 0x88 && op <= 0x8b) return 'mov';
  const t = {
    0x00: 'add', 0x01: 'add', 0x02: 'add', 0x03: 'add', 0x04: 'add', 0x05: 'add',
    0x08: 'or', 0x09: 'or', 0x0a: 'or', 0x0b: 'or', 0x0c: 'or', 0x0d: 'or',
    0x10: 'adc', 0x18: 'sbb', 0x20: 'and', 0x21: 'and', 0x22: 'and', 0x23: 'and',
    0x28: 'sub', 0x29: 'sub', 0x2a: 'sub', 0x2b: 'sub', 0x2c: 'sub', 0x2d: 'sub',
    0x30: 'xor', 0x31: 'xor', 0x32: 'xor', 0x33: 'xor', 0x34: 'xor', 0x35: 'xor',
    0x38: 'cmp', 0x39: 'cmp', 0x3a: 'cmp', 0x3b: 'cmp', 0x3c: 'cmp', 0x3d: 'cmp',
    0x68: 'push', 0x6a: 'push', 0x84: 'test', 0x85: 'test', 0x8d: 'lea',
    0x90: 'nop', 0x98: 'cwde', 0x99: 'cdq', 0xa8: 'test', 0xa9: 'test',
    0xc2: 'ret', 0xc3: 'ret', 0xc6: 'mov', 0xc7: 'mov', 0xc9: 'leave', 0xca: 'retf', 0xcb: 'retf',
    0xcc: 'int3', 0xcd: 'int', 0xe8: 'call', 0xe9: 'jmp', 0xeb: 'jmp', 0xf4: 'hlt'
  };
  if (t[op]) return t[op];
  if (op === 0x80 || op === 0x81 || op === 0x83) return ['add', 'or', 'adc', 'sbb', 'and', 'sub', 'xor', 'cmp'][modrmReg] || 'grp1';
  if (op === 0xff) return ['inc', 'dec', 'call', 'callf', 'jmp', 'jmpf', 'push', '?'][modrmReg] || 'grp5';
  if (op === 0xfe) return ['inc', 'dec'][modrmReg] || 'grp4';
  if (op === 0xf6 || op === 0xf7) return ['test', 'test', 'not', 'neg', 'mul', 'imul', 'div', 'idiv'][modrmReg] || 'grp3';
  return '(x86)';
}

export function fallbackDisassemble(bytes, opts = {}) {
  if (!(bytes instanceof Uint8Array)) { try { bytes = new Uint8Array(bytes); } catch { return { ok: false, engine: 'fallback', errors: ['Error: input is not a byte array.'], instructions: [] }; } }
  const bits = opts.bits === 16 || opts.bits === 32 || opts.bits === 64 ? opts.bits : (opts.mode === '32' ? 32 : opts.mode === '16' ? 16 : 64);
  const is64 = bits === 64;
  const base = Number(opts.base || 0) || 0;
  const instructions = [];
  let i = 0, bad = 0;
  const n = bytes.length;
  const byteHex = (u8) => { let s = ''; for (let k = 0; k < u8.length; k++) s += u8[k].toString(16).padStart(2, '0'); return s; };

  while (i < n) {
    const start = i;
    let opsize = bits === 16 ? 2 : 4;   // default operand size (bytes), ignoring prefixes
    let addrBits = bits;                 // default address size
    let rexW = false;
    // prefixes
    let guard = 0;
    while (i < n && PREFIX.has(bytes[i]) && guard++ < 14) {
      if (bytes[i] === 0x66) opsize = (bits === 16) ? 4 : 2;
      else if (bytes[i] === 0x67) addrBits = (bits === 16) ? 32 : (bits === 32 ? 16 : 32);
      i++;
    }
    // REX (64-bit only), must directly precede opcode
    if (is64 && i < n && (bytes[i] & 0xf0) === 0x40) { rexW = (bytes[i] & 0x08) !== 0; i++; }
    if (rexW) opsize = 8;
    if (i >= n) { instructions.push({ address: base + start, size: 1, bytes: bytes.subarray(start, start + 1), mnemonic: '(bad)', bad: true }); bad++; i = start + 1; continue; }

    let op = bytes[i++];
    let info, mn, modrmReg = 0;
    let twoByte = false;
    if (op === 0x0f) {
      twoByte = true;
      if (i >= n) { instructions.push({ address: base + start, size: i - start, bytes: bytes.subarray(start, i), mnemonic: '(bad)', bad: true }); bad++; continue; }
      const op2 = bytes[i++];
      info = op0FInfo(op2);
      if (info.three) { if (i < n) i++; } // consume the third opcode byte (0F 38/3A xx)
      mn = op2 >= 0x80 && op2 <= 0x8f ? 'j' + ['o', 'no', 'b', 'ae', 'e', 'ne', 'be', 'a', 's', 'ns', 'p', 'np', 'l', 'ge', 'le', 'g'][op2 - 0x80]
        : op2 === 0x05 ? 'syscall' : (op2 >= 0x90 && op2 <= 0x9f) ? 'set' : (op2 === 0xb6 || op2 === 0xb7) ? 'movzx' : (op2 === 0xbe || op2 === 0xbf) ? 'movsx' : (op2 === 0x1f) ? 'nop' : (op2 >= 0x40 && op2 <= 0x4f) ? 'cmov' : '(x86)';
    } else {
      info = opInfo(op, opsize, is64);
      mn = null; // set after modrm (for group reg)
    }
    // ModRM + SIB + displacement
    if (info.modrm) {
      if (i >= n) { pushBad(); continue; }
      const modrm = bytes[i++];
      modrmReg = (modrm >> 3) & 7;
      const mod = modrm >> 6, rm = modrm & 7;
      if (addrBits === 16) {
        if (mod === 0 && rm === 6) i += 2;
        else if (mod === 1) i += 1;
        else if (mod === 2) i += 2;
      } else {
        let sib = -1;
        if (mod !== 3 && rm === 4) { if (i >= n) { pushBad(); continue; } sib = bytes[i++]; }
        if (mod === 0) {
          if (rm === 5) i += 4; // disp32 (RIP-rel in 64-bit)
          else if (sib !== -1 && (sib & 7) === 5) i += 4; // SIB base none
        } else if (mod === 1) i += 1;
        else if (mod === 2) i += 4;
      }
    }
    // immediate
    if (!twoByte && info.imm && info.imm.startsWith('grp3')) {
      // F6/F7: only reg 0 and 1 (TEST) carry an immediate
      if (modrmReg <= 1) i += info.imm === 'grp3b' ? 1 : (opsize === 8 ? 4 : opsize);
      info = { ...info, imm: '0' };
    }
    i += immLen(info.imm, opsize, addrBits);

    if (i > n) { // ran off the end: clamp, mark bad
      instructions.push({ address: base + start, size: n - start, bytes: bytes.subarray(start, n), mnemonic: '(bad)', bad: true });
      bad++; i = n; continue;
    }
    if (mn == null) mn = mnemonic1(op, modrmReg);
    instructions.push({ address: base + start, size: i - start, bytes: bytes.subarray(start, i), mnemonic: mn });

    function pushBad() {
      instructions.push({ address: base + start, size: Math.max(1, i - start), bytes: bytes.subarray(start, Math.max(i, start + 1)), mnemonic: '(bad)', bad: true });
      bad++;
      if (i <= start) i = start + 1;
    }
  }

  const insns = instructions.map((ins) => ({
    address: ins.address, size: ins.size, bytesHex: byteHex(ins.bytes), mnemonic: ins.mnemonic, opStr: '',
    groups: ins.bad ? ['data'] : (/^j/.test(ins.mnemonic) ? ['branch'] : ins.mnemonic === 'call' ? ['call'] : /^ret/.test(ins.mnemonic) ? ['return'] : ins.mnemonic === 'nop' ? ['nop'] : []),
    isBranch: !ins.bad && /^j/.test(ins.mnemonic), isCall: ins.mnemonic === 'call', isRet: /^ret/.test(ins.mnemonic),
    target: null, targetName: null, comment: '', blockLeader: false
  }));
  const decodedBytes = insns.reduce((a, x) => a + x.size, 0);
  return {
    ok: true, engine: 'fallback', arch: 'x86', mode: String(bits), archLabel: 'x86 / x64 (length decoder, no operands)',
    instructions: insns, errors: [], functionStarts: [], findings: [],
    stats: { count: insns.length, badBytes: bad, decodedBytes, totalBytes: n, coverage: n ? +(decodedBytes / n * 100).toFixed(2) : 0, archLabel: 'x86 fallback', mode: String(bits), base, syntax: 'n/a', engineVersion: 'fallback' }
  };
}

function immLen(kind, opsize, addrBits) {
  switch (kind) {
    case 'b': return 1;
    case 'w': return 2;
    case 'z': return opsize === 2 ? 2 : 4;          // z never 8
    case 'v': return opsize;                         // 2|4|8
    case 'o': return addrBits === 16 ? 2 : addrBits === 32 ? 4 : 8; // moffs
    case 'p': return (opsize === 2 ? 2 : 4) + 2;     // far pointer
    case 'e': return 3;                               // enter iw, ib
    default: return 0;
  }
}
