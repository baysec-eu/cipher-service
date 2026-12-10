/**
 * Disassembly engine wrapper.
 *
 * Lazy-loads the vendored Capstone 5.0 WebAssembly engine (src/lib/disasm/vendor)
 * the same way the language packs load their assets: in Node (tests, CLI) the
 * .wasm is read from disk, in the browser or a worker it is fetched from the
 * same-origin static-asset URL that Vite emits. The initialised module is
 * cached, so the wasm is instantiated at most once per process / page.
 *
 * Everything degrades gracefully: if the asset is missing or fails to
 * instantiate, getEngine() resolves to { available: false, error } instead of
 * throwing, and callers fall back to the pure-JS length disassembler.
 */

// ---- architecture table -------------------------------------------------

// Friendly arch/mode selectors -> Capstone arch/mode constants. Filled in once
// the engine's Const map is available (the numeric values live in the wasm
// binding). Kept as a function of Const so we never hardcode the numbers here.
export function archTable(Const) {
  const C = Const;
  // mode options are { value, label, mode } where mode is combined into cs_mode
  return {
    x86: {
      label: 'x86 / x64',
      csArch: C.CS_ARCH_X86,
      modes: [
        { value: '64', label: '64-bit (x86-64)', mode: C.CS_MODE_64, bits: 64 },
        { value: '32', label: '32-bit (i386)', mode: C.CS_MODE_32, bits: 32 },
        { value: '16', label: '16-bit (real mode)', mode: C.CS_MODE_16, bits: 16 }
      ],
      syntax: true
    },
    arm: {
      label: 'ARM (32-bit)',
      csArch: C.CS_ARCH_ARM,
      modes: [
        { value: 'arm', label: 'ARM', mode: C.CS_MODE_ARM, bits: 32 },
        { value: 'thumb', label: 'Thumb', mode: C.CS_MODE_THUMB, bits: 32 }
      ],
      syntax: false
    },
    arm64: {
      label: 'ARM64 (AArch64)',
      csArch: C.CS_ARCH_ARM64,
      // the architecture label already names AArch64; the mode label is only
      // set for the arm64e (pointer-authentication) ABI of Mach-O slices
      modes: [
        { value: 'arm', label: '', mode: C.CS_MODE_ARM, bits: 64 },
        { value: 'arm64e', label: 'arm64e', mode: C.CS_MODE_ARM, bits: 64 }
      ],
      syntax: false
    },
    mips: {
      label: 'MIPS',
      csArch: C.CS_ARCH_MIPS,
      modes: [
        { value: 'mips64', label: 'MIPS64 (little-endian)', mode: C.CS_MODE_MIPS64 | C.CS_MODE_LITTLE_ENDIAN, bits: 64 },
        { value: 'mips32', label: 'MIPS32 (little-endian)', mode: C.CS_MODE_MIPS32 | C.CS_MODE_LITTLE_ENDIAN, bits: 32 },
        { value: 'mips64be', label: 'MIPS64 (big-endian)', mode: C.CS_MODE_MIPS64 | C.CS_MODE_BIG_ENDIAN, bits: 64 },
        { value: 'mips32be', label: 'MIPS32 (big-endian)', mode: C.CS_MODE_MIPS32 | C.CS_MODE_BIG_ENDIAN, bits: 32 }
      ],
      syntax: false
    },
    ppc: {
      label: 'PowerPC',
      csArch: C.CS_ARCH_PPC,
      modes: [
        { value: 'ppc32be', label: 'PPC32 (big-endian)', mode: C.CS_MODE_32 | C.CS_MODE_BIG_ENDIAN, bits: 32 },
        { value: 'ppc64be', label: 'PPC64 (big-endian)', mode: C.CS_MODE_64 | C.CS_MODE_BIG_ENDIAN, bits: 64 },
        { value: 'ppc64le', label: 'PPC64 (little-endian)', mode: C.CS_MODE_64 | C.CS_MODE_LITTLE_ENDIAN, bits: 64 }
      ],
      syntax: false
    },
    sparc: {
      label: 'SPARC',
      csArch: C.CS_ARCH_SPARC,
      modes: [
        { value: 'sparc', label: 'SPARC (big-endian)', mode: C.CS_MODE_BIG_ENDIAN, bits: 32 },
        { value: 'sparcv9', label: 'SPARC V9 (big-endian)', mode: C.CS_MODE_BIG_ENDIAN | C.CS_MODE_V9, bits: 64 }
      ],
      syntax: false
    },
    sysz: {
      label: 'SystemZ (s390x)',
      csArch: C.CS_ARCH_SYSZ,
      modes: [{ value: 'sysz', label: 'SystemZ (big-endian)', mode: C.CS_MODE_BIG_ENDIAN, bits: 64 }],
      syntax: false
    }
  };
}

// Arches that are NOT in the vendored engine build. The build is the standard
// Capstone 5.0 one, which compiles in x86, ARM and ARM64; the rest below are
// recognised names so the selector and the integration layer can report an
// honest reason instead of a cryptic engine error. getEngine() prunes archTable
// to whatever the loaded wasm actually supports (via cs_support), so this list
// is the fallback explanation only.
export const UNSUPPORTED_ARCHS = {
  mips: 'MIPS is not included in the vendored engine build.',
  ppc: 'PowerPC is not included in the vendored engine build.',
  sparc: 'SPARC is not included in the vendored engine build.',
  sysz: 'SystemZ is not included in the vendored engine build.',
  riscv: 'RISC-V is not included in the vendored engine build.'
};

// ---- lazy loader ---------------------------------------------------------

let enginePromise = null;
let engineObj = null;

function isNode() {
  return typeof process !== 'undefined' && !!(process.versions && process.versions.node)
    && typeof window === 'undefined';
}

async function readWasmBytes() {
  if (isNode()) {
    const fs = await import(/* @vite-ignore */ 'node:fs');
    const url = new URL('./vendor/capstone.wasm', import.meta.url);
    return new Uint8Array(fs.readFileSync(url));
  }
  const { default: wasmUrl } = await import('./vendor/capstoneWasmUrl.js');
  const res = await fetch(wasmUrl);
  if (!res.ok) throw new Error('could not fetch engine asset (HTTP ' + res.status + ')');
  return new Uint8Array(await res.arrayBuffer());
}

/**
 * Resolve to the shared engine object:
 *   { available: true, Capstone, Const, version, archTable }
 * or on failure (never throws):
 *   { available: false, error }
 */
export async function getEngine() {
  if (engineObj) return engineObj;
  if (!enginePromise) {
    enginePromise = (async () => {
      try {
        const mod = await import('./vendor/capstoneGlue.mjs');
        const wasm = await readWasmBytes();
        await mod.loadCapstone({ wasmBinary: wasm });
        const v = mod.Capstone.version();
        // Keep only the architectures this particular wasm build compiled in.
        const full = archTable(mod.Const);
        const table = {};
        for (const k of Object.keys(full)) {
          let ok = true;
          try { ok = mod.Capstone.support(full[k].csArch); } catch { ok = true; }
          if (ok) table[k] = full[k];
        }
        engineObj = {
          available: true,
          Capstone: mod.Capstone,
          Const: mod.Const,
          version: v.major + '.' + v.minor,
          table,
          supportedArchs: Object.keys(table)
        };
      } catch (e) {
        engineObj = { available: false, error: (e && e.message) ? e.message : String(e) };
      }
      return engineObj;
    })();
  }
  return enginePromise;
}

/** True if the engine asset is present and instantiated. Never throws. */
export async function engineAvailable() {
  const e = await getEngine();
  return !!e.available;
}

/**
 * Translate an (arch, mode) selector pair into Capstone constants.
 * Returns { csArch, csMode, archName, modeName, bits, syntaxCapable } or
 * { error } for an unknown or unsupported selection.
 */
export function resolveSelection(table, arch, mode) {
  const a = (arch || 'x86').toLowerCase();
  if (UNSUPPORTED_ARCHS[a]) return { error: UNSUPPORTED_ARCHS[a] };
  const entry = table[a];
  if (!entry) return { error: 'Unknown architecture "' + arch + '". Known: ' + Object.keys(table).join(', ') + '.' };
  let m = entry.modes.find((x) => x.value === (mode || '').toLowerCase());
  if (!m) m = entry.modes[0];
  return {
    csArch: entry.csArch,
    csMode: m.mode,
    archName: a,
    archLabel: entry.label,
    modeName: m.value,
    modeLabel: m.label,
    bits: m.bits,
    syntaxCapable: !!entry.syntax
  };
}
