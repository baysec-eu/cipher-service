/**
 * Baysec Cipher - static multi-architecture disassembler.
 *
 * A static, annotation-only disassembler for the File Analyzer and a shellcode
 * workspace. No emulation, no YARA (both out of scope). The decode engine is a
 * prebuilt Capstone 5.0 compiled to WebAssembly, vendored under ./vendor and
 * lazy-loaded as a same-origin static asset (see engine.js). If that asset is
 * missing it degrades to a pure-JS x86/x64 length decoder (fallback.js).
 *
 * Public API for the catalogue and the File Analyzer:
 *   OPS, PARAMS                     - catalogue registration (report.js)
 *   disassemble(bytes, opts)        - structured async disassembly (disassemble.js)
 *   disasmReport / shellcodeDisasmReport - text reports (report.js)
 *   disassembleBinary(bytes, opts)  - whole PE/ELF/Mach-O helper (integration.js)
 *   detectFormat, archFromPE/ELF/MachO, peSymbols/elfSymbols/machoSymbols
 *   imageContext / binaryFunctionStarts - function starts of a whole image
 *                                   (entry, exports, symbols, unwind and
 *                                   function-start tables, stubs, sections)
 *   execSectionsFor                 - code sections with file offsets
 *   stringReferences(bytes, { needles, sliceCpu?, maxRefs?, deadlineMs?, signal? }) -> Promise<{
 *       ok, warnings, truncated?, reason?, elapsedMs?, results: [{ needle, truncated,
 *         strings: [{ va, text }],
 *         refs: [{ address, string, function: null | { address, name, display,
 *                  source, reason } }] }] }>
 *                                   - which functions reference given strings
 *     (xrefs.js): finds each needle (UTF-8, UTF-16LE, UTF-32LE) in the data sections,
 *     then the code forming those addresses (x86-64 RIP-relative, x86-32
 *     absolute, AArch64 adrp+add/ldr and adr), each candidate confirmed, and
 *     names the containing function from the image's own tables (`source` is
 *     the table: entry, export, symbol, pclntab, unwind, function-starts, stub,
 *     section ...; `display` is demangled). One pass over the code bytes, no
 *     full disassembly; at most maxRefs (default 200) references per needle.
 *     The scan is synchronous once the engine is loaded: pass deadlineMs (and /
 *     or an AbortSignal) to bound it; the loops check it and, when it expires,
 *     resolve to { ok: true, truncated: true, reason: 'time budget', results so far }.
 *   getEngine, engineAvailable      - engine lifecycle (engine.js)
 *   fallbackDisassemble             - pure-JS fallback (fallback.js)
 */

export { OPS, PARAMS, disasmReport, shellcodeDisasmReport, coerceBytes } from './report.js';
export { disassemble, hexAddr, isPadding } from './disassemble.js';
export { SOURCE_LABELS, SOURCE_RANK } from './sources.js';
export { stringReferences } from './xrefs.js';
export { fallbackDisassemble } from './fallback.js';
export { getEngine, engineAvailable, resolveSelection, archTable, UNSUPPORTED_ARCHS } from './engine.js';
export {
  disassembleBinary, detectFormat,
  archFromPE, archFromELF, archFromMachO, machoCpuSubtype,
  peSymbols, elfSymbols, machoSymbols,
  imageContext, binaryFunctionStarts, execSectionsFor
} from './integration.js';
