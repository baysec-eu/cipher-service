/**
 * Text report operations for the disassembler.
 *
 * disasmReport(input, arch, mode, base, syntax) and shellcodeDisasmReport(input)
 * take the catalogue's single string `input` (hex / base64 / data URL / raw, via
 * toBytes, plus loose shellcode byte lists) and return a readable multi-line
 * string. On unusable input they return a string that starts with "Error: ".
 *
 * These complement the existing byte-pattern "Shellcode Analyze" op: this one
 * actually decodes instructions rather than matching byte signatures.
 */

import { toBytes, hexToBytes } from '../binary/binUtils.js';
import { disassemble, hexAddr } from './disassemble.js';
import { engineAvailable } from './engine.js';
import { fallbackDisassemble } from './fallback.js';
import { disassembleBinary, detectFormat } from './integration.js';

// Accept loose shellcode forms (\xNN, 0xNN, comma/space separated) in addition
// to the standard encodings toBytes understands.
export function coerceBytes(input) {
  const s = (input == null ? '' : String(input)).trim();
  if (s === '') return new Uint8Array(0);
  // Loose shellcode notation only when the WHOLE input is such a list. A data
  // URL or base64 text can contain "0xNN"-looking fragments by chance and must
  // never be reinterpreted as a byte list.
  if (!/^data:/i.test(s)) {
    const loose = /^(?:\s|,|;|\{|\}|\[|\]|"|'|\+|\\x[0-9a-fA-F]{2}|0x[0-9a-fA-F]{2}(?![0-9a-fA-F]))+$/;
    if (s.length < 64 * 1024 * 1024 && /\\x[0-9a-fA-F]{2}|0x[0-9a-fA-F]{2}/.test(s.slice(0, 4096)) && loose.test(s)) {
      const esc = s.match(/\\x[0-9a-fA-F]{2}|0x[0-9a-fA-F]{2}/g) || [];
      if (esc.length >= 1) {
        try { return hexToBytes(esc.map((h) => h.slice(2)).join('')); } catch { /* fall through */ }
      }
    }
  }
  return toBytes(s);
}

const fmtHex = hexAddr;

function formatListing(res, title) {
  const L = [];
  L.push(title);
  L.push('='.repeat(title.length));
  if (!res.ok) { return 'Error: ' + (res.errors && res.errors.length ? res.errors.join(' ') : 'disassembly failed') + '.'; }
  const st = res.stats;
  L.push('Architecture:  ' + res.archLabel + (res.stats && res.stats.mode ? ', ' + res.stats.mode : '') + (res.mode ? '  (mode ' + res.mode + ')' : ''));
  L.push('Engine:        ' + (res.engine === 'fallback' ? 'pure-JS length decoder (fallback, no operands)' : 'WebAssembly disassembler'));
  if (st.syntax && st.syntax !== 'n/a') L.push('Syntax:        ' + st.syntax);
  L.push('Base address:  ' + fmtHex(st.base));
  L.push('Instructions:  ' + st.count + '   decoded ' + st.decodedBytes + '/' + st.totalBytes + ' bytes (' + st.coverage + '% coverage)' + (st.badBytes ? ', ' + st.badBytes + ' undecodable byte(s)' : ''));
  if (res.functionStarts && res.functionStarts.length) {
    L.push('Function starts: ' + res.functionStarts.length);
  }
  L.push('');
  // listing; a function start gets its own label line (name or sub_<addr>)
  const fnAt = new Map((res.functionStarts || []).map((f) => [f.address, f]));
  for (const ins of res.instructions) {
    const fn = fnAt.get(ins.address);
    if (fn) {
      if (L[L.length - 1] !== '') L.push('');
      L.push((fn.name || 'sub_' + ins.address.toString(16)) + ':   ; function start - ' + fn.reason);
    }
    const addr = ins.address.toString(16).padStart(8, '0');
    const bytes = (ins.bytesHex.match(/../g) || []).join(' ');
    let line = addr + '  ' + bytes.padEnd(24).slice(0, Math.max(24, bytes.length)) + '  ' + ins.mnemonic + (ins.opStr ? ' ' + ins.opStr : '');
    const notes = [];
    if (ins.blockLeader && ins.address !== res.instructions[0].address) notes.push('block');
    if (ins.targetName) notes.push('-> ' + ins.targetName);
    if (ins.comment) notes.push(ins.comment);
    if (notes.length) line += '   ; ' + notes.join('  ');
    L.push(line);
  }
  if (res.functionStarts && res.functionStarts.length) {
    L.push('');
    L.push('Function starts (' + res.functionStarts.length + '):');
    for (const f of res.functionStarts) L.push('  ' + fmtHex(f.address) + (f.name ? '  ' + f.name : '') + '   [' + f.reason + ']');
  }
  if (res.findings && res.findings.length) {
    L.push('');
    L.push('Observations (descriptive, not a verdict):');
    for (const f of res.findings) L.push('  [' + f.kind + '] ' + fmtHex(f.address) + '  ' + f.detail);
  }
  if (res.errors && res.errors.length) {
    L.push('');
    for (const e of res.errors) L.push('Note: ' + e);
  }
  return L.join('\n');
}

export async function disasmReport(input, arch, mode, base, syntax) {
  const bytes = coerceBytes(input);
  if (bytes.length === 0) return 'Error: no input bytes. Provide hex, base64, a data URL, or a shellcode byte list.';
  const baseNum = parseBase(base);
  if (baseNum == null) return 'Error: base address "' + base + '" is not a valid number (use decimal or 0x hex).';
  const available = await engineAvailable();
  if (!available) {
    const a = (arch || 'x86').toLowerCase();
    if (a !== 'x86') return 'Error: disassembler unavailable (engine asset missing) and the pure-JS fallback only supports x86/x64.';
    const res = fallbackDisassemble(bytes, { mode: mode || '64', base: baseNum });
    return formatListing(res, 'Disassembly (fallback)');
  }
  // An executable image is disassembled per executable section at its real
  // addresses, with the architecture taken from its header, not as raw bytes.
  if (detectFormat(bytes) && baseNum === 0) {
    const bin = await disassembleBinary(bytes, { maxSectionBytes: 256 * 1024 * 1024 });
    if (bin.ok) {
      const parts = ['Executable: ' + bin.format + ', ' + bin.archLabel + (bin.modeLabel ? ' ' + bin.modeLabel : '') + (bin.entry != null ? ', entry point ' + fmtHex(bin.entry) : '') + ', ' + bin.sections.length + ' executable section(s), ' + bin.symbolsUsed + ' symbol name(s) used'];
      for (const w of bin.warnings || []) parts.push('Note: ' + w);
      for (const sec of bin.sections) {
        parts.push('');
        parts.push(formatListing(sec.result, 'Section ' + (sec.name || '(unnamed)') + ' at ' + fmtHex(sec.va) + ' (' + sec.size + ' bytes)'));
      }
      return parts.join('\n');
    }
  }
  const res = await disassemble(bytes, { arch: arch || 'x86', mode: mode || '64', base: baseNum, syntax: syntax || 'intel' });
  return formatListing(res, 'Disassembly');
}

export async function shellcodeDisasmReport(input) {
  const bytes = coerceBytes(input);
  if (bytes.length === 0) return 'Error: no input bytes. Provide hex, base64, a data URL, or a shellcode byte list.';
  const available = await engineAvailable();
  if (!available) {
    const res = fallbackDisassemble(bytes, { mode: '64', base: 0 });
    return formatListing(res, 'Shellcode disassembly (fallback, x64)');
  }
  // Try x64 first, then x86-32; keep the decode with the better coverage.
  const r64 = await disassemble(bytes, { arch: 'x86', mode: '64', base: 0 });
  const r32 = await disassemble(bytes, { arch: 'x86', mode: '32', base: 0 });
  const score = (r) => (r.ok ? (r.stats.coverage - r.stats.badBytes * 2) : -1);
  const best = score(r64) >= score(r32) ? r64 : r32;
  const label = best === r64 ? 'x64' : 'x86 (32-bit)';
  const other = best === r64 ? r32 : r64;
  let out = formatListing(best, 'Shellcode disassembly (' + label + ')');
  out += '\n\nTried both widths: x64 coverage ' + (r64.ok ? r64.stats.coverage : 'n/a') + '% (' + (r64.ok ? r64.stats.badBytes : '-') + ' bad), '
    + 'x86 coverage ' + (r32.ok ? r32.stats.coverage : 'n/a') + '% (' + (r32.ok ? r32.stats.badBytes : '-') + ' bad). Showing ' + label + '.';
  if (other && other.ok && other.stats.coverage > (best.stats.coverage)) out += ' (coverage was close; the other width may fit better.)';
  return out;
}

function parseBase(base) {
  if (base == null || base === '') return 0;
  const s = String(base).trim();
  const n = /^0x/i.test(s) ? parseInt(s, 16) : Number(s);
  return Number.isFinite(n) ? n : null;
}

// ---- catalogue wiring ----------------------------------------------------

export const OPS = [
  {
    id: 'disassemble',
    name: 'Disassemble',
    type: 'analysis',
    category: 'binary_analysis',
    func: (input, arch, bits, base, syntax) => disasmReport(input, arch, bits, base, syntax),
    params: ['disasmArch', 'disasmBits', 'disasmBase', 'disasmSyntax']
  },
  {
    id: 'shellcode_disasm',
    name: 'Shellcode Disassemble',
    type: 'analysis',
    category: 'binary_analysis',
    func: (input) => shellcodeDisasmReport(input),
    params: []
  }
];

export const PARAMS = {
  disasmArch: {
    type: 'select',
    label: 'Architecture',
    description: 'CPU architecture of the code (vendored engine build: x86, ARM, ARM64)',
    default: 'x86',
    options: [
      { value: 'x86', label: 'x86 / x64' },
      { value: 'arm', label: 'ARM (32-bit)' },
      { value: 'arm64', label: 'ARM64 (AArch64)' }
    ]
  },
  disasmBits: {
    type: 'select',
    label: 'Mode / width',
    description: 'Instruction width or sub-mode; a value that does not fit the architecture falls back to its default',
    default: '64',
    options: [
      { value: '64', label: 'x86 64-bit' },
      { value: '32', label: 'x86 32-bit' },
      { value: '16', label: 'x86 16-bit' },
      { value: 'arm', label: 'ARM / AArch64' },
      { value: 'thumb', label: 'ARM Thumb' }
    ]
  },
  disasmBase: {
    type: 'string',
    label: 'Base address',
    description: 'Virtual address of the first byte (decimal or 0x hex)',
    default: '0x0',
    placeholder: '0x401000'
  },
  disasmSyntax: {
    type: 'select',
    label: 'x86 syntax',
    description: 'Assembly syntax for x86/x64 (ignored on other architectures)',
    default: 'intel',
    options: [
      { value: 'intel', label: 'Intel' },
      { value: 'att', label: 'AT&T' }
    ]
  }
};
