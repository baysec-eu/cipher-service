/**
 * Rust binary metadata recovered from embedded strings: compiler commit hash
 * (from "/rustc/<commit>/library/..." panic-location paths), compiler version
 * strings, crates with versions (from Cargo registry source paths), git
 * dependencies and the project's own source files.
 */

import { toBytes } from './binUtils.js';
import { extractStringsWithOffsets } from './iocScan.js';

const RE_COMMIT = /[/\\]rustc[/\\]([0-9a-f]{40})[/\\]/g;
const RE_VERSION = /\brustc(?: version)? (\d+\.\d+\.\d+(?:-(?:nightly|beta(?:\.\d+)?|dev))?)(?: \(([0-9a-f]{7,40}) (\d{4}-\d{2}-\d{2})\))?/g;
// <CARGO_HOME>/registry/src/<index>-<16 hex>/<crate>-<version>/
const RE_REGISTRY = /registry[/\\]src[/\\]([A-Za-z0-9_.-]+?-[0-9a-f]{16})[/\\]([A-Za-z0-9_-]+?)-(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+?)?(?:\+[0-9A-Za-z.-]+?)?)[/\\]/g;
// source-tarball builds of the toolchain (distribution packages) embed rustc-<version>-src/library/...
const RE_SRC_TARBALL = /rustc-(\d+\.\d+\.\d+(?:-(?:nightly|beta(?:\.\d+)?))?)-src[/\\]library[/\\]/g;
const RE_VENDOR = /[/\\]vendor[/\\]([A-Za-z0-9_-]+)-(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?)[/\\]/g;
const RE_GIT = /git[/\\]checkouts[/\\]([A-Za-z0-9_.-]+?)-([0-9a-f]{16})[/\\]([0-9a-f]{7,40})[/\\]/g;
// Rust packs string literals without separators, so paths are anchored on well-known starts
const RE_RS = /(?:[A-Za-z]:\\(?:Users|build|src|projects|work|dev|code|a|b)\\|\/(?:Users|home|root|private|tmp|build|builds|opt|mnt|workspace|work|usr|var|app|github|runner|data|code|projects)\/|(?:(?<![A-Za-z0-9_/\\.-])|(?<=\.rs))(?:src|crates|examples|benches|tests)[/\\])[^\s"'<>|*?]{0,300}?\.rs/g;
const TOOLCHAIN_PATH = /rustc[/\\][0-9a-f]{40}|rustc-\d+\.\d+\.\d+[^/\\]*-src|registry[/\\]src[/\\]|git[/\\]checkouts[/\\]|[/\\]vendor[/\\]|(?:^|[/\\])library[/\\](?:core|std|alloc|proc_macro|test|panic_unwind|panic_abort|backtrace|stdarch|portable-simd)[/\\]/;

/**
 * @returns {{ isRust: boolean, commits: [{hash, count}], versions: [{version, hash, date}], crates: [{name, version, registry, count}],
 *             gitDeps: [{name, checkout, rev}], projectSources: string[], toolchainSources: number }}
 */
export function rustMetadata(bytes) {
  const strings = extractStringsWithOffsets(bytes, 6);
  const commits = new Map(), versions = new Map(), crates = new Map(), git = new Map(), proj = new Set();
  let toolchain = 0;
  let markers = 0;
  for (const { text } of strings) {
    if (/rust_panic|RUST_BACKTRACE|rust_begin_unwind|core::panicking|\/rustc\/|\\rustc\\/.test(text)) markers++;
    if (/rustc/.test(text)) {
      if (text.includes('-src')) markers++;
      for (const m of text.matchAll(RE_COMMIT)) commits.set(m[1], (commits.get(m[1]) || 0) + 1);
      for (const m of text.matchAll(RE_SRC_TARBALL)) {
        const k = m[1] + '|tarball';
        if (!versions.has(k)) versions.set(k, { version: m[1], hash: null, date: null, source: 'toolchain source path' });
      }
      for (const m of text.matchAll(RE_VERSION)) {
        const k = m[1] + '|' + (m[2] || '');
        if (!versions.has(k)) versions.set(k, { version: m[1], hash: m[2] || null, date: m[3] || null });
      }
    }
    if (/registry|checkouts/.test(text)) {
      for (const m of text.matchAll(RE_REGISTRY)) {
        const k = m[2] + '@' + m[3];
        const e = crates.get(k) || { name: m[2], version: m[3], registry: m[1], count: 0 };
        e.count++;
        crates.set(k, e);
      }
      for (const m of text.matchAll(RE_GIT)) git.set(m[1] + '@' + m[3], { name: m[1], checkout: m[2], rev: m[3] });
    }
    if (/vendor/.test(text)) {
      for (const m of text.matchAll(RE_VENDOR)) {
        const k = m[1] + '@' + m[2];
        const e = crates.get(k) || { name: m[1], version: m[2], registry: 'vendored', count: 0 };
        e.count++;
        crates.set(k, e);
      }
    }
    if (text.includes('.rs')) {
      for (const m of text.matchAll(RE_RS)) {
        const v = m[0];
        if (TOOLCHAIN_PATH.test(v)) { toolchain++; continue; }
        proj.add(v);
      }
    }
  }
  const crateList = [...crates.values()].sort((a, b) => a.name.localeCompare(b.name) || a.version.localeCompare(b.version, undefined, { numeric: true }));
  return {
    isRust: commits.size > 0 || markers > 0 || crateList.length > 0,
    commits: [...commits.entries()].map(([hash, count]) => ({ hash, count })).sort((a, b) => b.count - a.count),
    versions: [...versions.values()],
    crates: crateList,
    gitDeps: [...git.values()],
    projectSources: [...proj].sort(),
    toolchainSources: toolchain
  };
}

export function rustMetadataReport(input) {
  let bytes;
  try { bytes = toBytes(input); } catch (e) { return 'Error: could not decode input bytes: ' + e.message; }
  if (!bytes.length) return 'Error: no input bytes supplied.';
  let r;
  try { r = rustMetadata(bytes); } catch (e) { return 'Error: Rust metadata scan failed: ' + e.message; }
  const L = ['Rust Metadata', '='.repeat(60)];
  if (!r.isRust) { L.push('No Rust toolchain or crate paths found in the strings.'); return L.join('\n'); }
  L.push('Compiler commit(s):');
  if (!r.commits.length) L.push('  (no /rustc/<commit>/ paths found)');
  for (const c of r.commits) L.push(`  ${c.hash}  (${c.count} path string(s))`);
  L.push('Compiler version string(s):');
  if (!r.versions.length) L.push('  (none embedded)');
  for (const v of r.versions) L.push(`  rustc ${v.version}${v.hash ? ' (' + v.hash + ' ' + v.date + ')' : ''}${v.source ? '  [' + v.source + ']' : ''}`);
  L.push('');
  L.push(`Crates from Cargo registry paths (${r.crates.length})`);
  L.push('-'.repeat(60));
  if (!r.crates.length) L.push('  none');
  for (const c of r.crates) L.push(`  ${c.name} ${c.version}  (${c.registry})`);
  if (r.gitDeps.length) {
    L.push('');
    L.push(`Git dependencies (${r.gitDeps.length})`);
    L.push('-'.repeat(60));
    for (const g of r.gitDeps) L.push(`  ${g.name} @ ${g.rev}`);
  }
  L.push('');
  L.push(`Project source paths (${r.projectSources.length})`);
  L.push('-'.repeat(60));
  if (!r.projectSources.length) L.push('  none');
  for (const s of r.projectSources) L.push('  ' + s);
  return L.join('\n');
}

export const OPS = [
  { id: 'rust_metadata', name: 'Rust Metadata', category: 'binary_analysis', func: rustMetadataReport, params: [] }
];
