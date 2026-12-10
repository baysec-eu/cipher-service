// Findings for one analyzed file, ordered by severity. Each finding names the
// tab that holds the evidence so the view can link to it.

import { SEV_ORDER, safeText } from './ui.jsx';
import { classifyCodeEntries } from './lib/archiveKinds.js';
import { capabilityFindings, identifyRuntime, RUNTIME_TLS } from '../../lib/binary/capSeverity.js';

const fmt = (n) => (n < 1024 ? `${n} B` : n < 1048576 ? `${(n / 1024).toFixed(1)} KB` : n < 1073741824 ? `${(n / 1048576).toFixed(2)} MB` : `${(n / 1073741824).toFixed(2)} GB`);
const hx = (v) => `0x${Number(v).toString(16)}`;

// Go runtime data sections hold compressed tables and pointer-free data by design: high entropy there is normal
// compressed debug sections (zlib-compressed DWARF) are compressed by design
const ZDEBUG = /^(?:\.zdebug|__zdebug)/i;
const GO_DATA_SECTIONS = /^(?:\.|__)(?:noptrdata|noptrbss|gopclntab|gosymtab|go\.buildinfo|typelink|itablink|go\.fipsinfo|rodata)$/i;

export function buildFindings(r) {
  const f = [];
  // `key` names the fact (kind:subject) so the same fact from two analyzers is shown once;
  // `prefer` marks the wording to keep when two sources report it.
  const add = (severity, title, detail, tab, offset, key, prefer) => f.push({ severity, title, detail, tab, offset, key, prefer });
  const id = r.ident;
  if (!id) return f;
  // script extensions on text are not a mismatch; no rename advice for files too short to identify
  const scriptExt = /^(ps1|psm1|bat|cmd|vbs|vbe|js|jse|wsf|hta|sh|py)$/i.test(id.extension || '');
  const size = r.hashes && r.hashes.size != null ? r.hashes.size : null;
  if (id.mismatch && !(scriptExt && ['text', 'script'].includes(id.family)) && !(size != null && size < 16)) add(id.mismatch.severity, id.mismatch.title, id.mismatch.detail, 'overview');
  if (id.doubleExtension) add('high', id.doubleExtension.title, id.doubleExtension.detail, 'overview');
  if (id.bidiName) add('high', id.bidiName.title, id.bidiName.detail, 'overview');
  if (id.macros) add('high', 'Document contains macros', 'VBA or XLM macro storage is present.', 'overview');
  for (const s of id.secondary || []) {
    if (s.kind === 'polyglot') add('medium', `Polyglot: also a valid ${s.type}`, s.how || '', 'embedded', s.offset, s.offset != null ? `region:${s.offset}` : undefined);
  }

  // executables
  const exe = r.exe && !r.exe.error ? r.exe : null;
  const det = r.detection && !r.detection.error ? r.detection : null;
  if (det) {
    const peBad = exe && exe.kind === 'pe' && (exe.model.numSections > 96 || (exe.model.sections || []).length < (exe.model.numSections || 0));
    for (const p of peBad ? [] : det.findings.filter((x) => x.kind === 'packer')) {
      add(p.confidence === 'high' ? 'high' : 'medium', `Packer / protector: ${p.name}`, `${p.evidence}. The real code and imports appear only after unpacking.`, 'overview', p.offset);
    }
  }
  if (exe && exe.kind === 'pe') {
    const pe = exe.model;
    // truncated headers: fields past the cut are null; the root cause comes from the PE details anomalies, no facts are derived from missing fields
    const cut = !!pe.truncated;
    // a section table the loader would reject: one finding, nothing derived from its entries
    const badTable = pe.numSections > 96 || (!cut && (pe.sections || []).length < (pe.numSections || 0));
    if (badTable) add('high', `Section table invalid (${pe.numSections} declared${pe.numSections > 96 ? '; the loader accepts at most 96' : `, ${(pe.sections || []).length} fit in the file`})`, 'Section-based facts (permissions, entropy, entry point, packing) are not derived from it.', 'overview', undefined, 'section-table-invalid');
    const rwxList = [];
    for (const s of badTable ? [] : pe.sections || []) {
      const nm = s.name || '(unnamed)';
      if (s.perm === 'RWX') rwxList.push(s);
      if (s.entropy >= 7.2 && s.rawSize > 512 && !GO_DATA_SECTIONS.test(nm) && !ZDEBUG.test(nm)) add('medium', `Section ${nm} has entropy ${s.entropy.toFixed(2)}`, 'Compressed or encrypted content.', 'sections', s.rawPointer);
      if (s.rawSize === 0 && s.virtualSize > 0 && /X/.test(s.perm)) add('medium', `Executable section ${nm} is empty on disk`, `Filled at run time (virtual size ${s.virtualSize} bytes).`, 'sections', undefined, `empty-exec:${nm.toLowerCase()}`);
    }
    // one fact, one finding: all writable + executable sections together
    if (rwxList.length) add('high', rwxList.length === 1 ? `Section ${rwxList[0].name || '(unnamed)'} is writable and executable` : `${rwxList.length} sections are writable and executable`, `${rwxList.map((x) => x.name || '(unnamed)').join(', ')}. Typical for packers and self-modifying code.`, 'sections', rwxList[0].rawPointer, 'rwx-sections');
    const imps = pe.imports || [];
    const total = imps.reduce((a, i) => a + i.funcs.length, 0);
    const names = new Set(imps.flatMap((i) => i.funcs.map((x) => String(x.name || '').toLowerCase())));
    if (!cut && total > 0 && total < 20 && (names.has('getprocaddress') || names.has('loadlibrarya') || names.has('loadlibraryw'))) add('medium', `Only ${total} imports, with LoadLibrary / GetProcAddress`, 'The real imports are most likely resolved at run time.', 'imports');
    if (!cut && !pe.importError && !imps.length && !pe.isDotNet) add('medium', 'No import table', 'APIs may be resolved manually.', 'imports');
    const ep = pe.entryPoint;
    const epSec = (pe.sections || []).find((s) => ep >= s.virtualAddress && ep < s.virtualAddress + Math.max(s.virtualSize, s.rawSize));
    if (cut || badTable || ep == null) { /* entry point or section table not available */ } else if (ep && !epSec) add('medium', 'Entry point is outside every section', `RVA ${hx(ep)}.`, 'sections');
    else if (epSec && !/X/.test(epSec.perm)) add('medium', `Entry point is in a non-executable section (${epSec.name})`, `RVA ${hx(ep)}.`, 'sections', undefined, 'ep-section');
    else if (epSec && pe.sections.indexOf(epSec) === pe.sections.length - 1 && pe.sections.length > 1) add('low', `Entry point is in the last section (${epSec.name})`, 'Common for packed or patched files.', 'sections');
    if (!cut && pe.overlaySize > 0) add('info', `Overlay: ${fmt(pe.overlaySize)} after the last section`, `Starts at offset ${hx(pe.overlayOffset)}.`, 'hex', pe.overlayOffset, `region:${pe.overlayOffset}`);
    const flags = (pe.dllCharFlags || []).join(' ');
    // ASLR / DEP flags are user-mode mitigations; kernel drivers (native subsystem) are relocated by the loader anyway
    const native = pe.subsystem === 1 || pe.subsystemName === 'NATIVE';
    const known = !cut && pe.dllChars != null;
    if (known && !native && !/ASLR|DYNAMIC_BASE/.test(flags)) add('low', 'ASLR is disabled', 'DYNAMIC_BASE is not set.', 'overview');
    if (known && !native && !/DEP|NX_COMPAT/.test(flags)) add('low', 'DEP is disabled', 'NX_COMPAT is not set.', 'overview');
    if (pe.timeDateStamp && pe.timeDateStamp * 1000 > Date.now() + 86400000) add(pe.isDotNet ? 'info' : 'low', 'Compile timestamp is in the future', `${new Date(pe.timeDateStamp * 1000).toISOString()}. Forged, or a reproducible build that stores a hash in this field.`, 'overview');
    for (const w of pe.warnings || []) add('low', 'Parser warning', w, 'overview');
  }
  if (exe && exe.kind === 'elf') {
    const m = exe.model;
    for (const s of m.segments || []) if (/W/.test(s.perm) && /X/.test(s.perm)) add('high', `Segment ${s.typeName} is writable and executable`, 'Typical for packers and self-modifying code.', 'sections');
    for (const s of m.sections || []) if (s.entropy >= 7.2 && Number(s.size) > 512 && !/debug/.test(s.name || '') && !GO_DATA_SECTIONS.test(s.name || '') && !ZDEBUG.test(s.name || '') && !/COMPRESSED/.test(String(s.flags || ''))) add('medium', `Section ${s.name || '(unnamed)'} has entropy ${s.entropy.toFixed(2)}`, 'Compressed or encrypted content.', 'sections', Number(s.offset));
    if (m.sections && !m.sections.length) add('medium', 'No section headers', 'A stripped section table is common in packed ELF files.', 'sections');
    for (const w of m.warnings || []) add('low', 'Parser warning', w, 'overview');
  }
  const wc = r.winCaps && !r.winCaps.error ? r.winCaps : null;
  if (wc) for (const x of capabilityFindings(r).findings) { add(x.severity, x.title, x.detail, x.tab); if (x.unverified) Object.assign(f[f.length - 1], { unverified: true, reason: x.reason, addresses: x.addresses || [] }); }
  if (!wc && r.caps && r.caps.groups) {
    const real = new Map();
    if (exe && exe.kind === 'pe') for (const i of exe.model.imports || []) for (const fn of i.funcs) if (fn.name) real.set(fn.name.toLowerCase(), fn.name);
    for (const c of r.caps.groups) {
      const items = c.items.map((x) => real.get(x.api) || x.name || x.api).join(', ');
      if (/process injection/i.test(c.tag) && c.items.length >= 2) add('medium', 'APIs used for process injection', items, 'caps');
      else if (/persistence|anti-debug|anti-vm|keylogging/i.test(c.tag)) add('low', c.tag, items, 'caps');
    }
  }

  // archives
  const ar = r.archive && !r.archive.error ? r.archive : null;
  if (ar) {
    if ((ar.wrapper && ar.wrapper.truncated) || ar.truncated) add('medium', 'Truncated gzip stream', 'The trailer is not plausible for the compressed data; the declared size is not trusted and no ratio is computed.', 'contents');
    if (ar.headerEncrypted) add('medium', 'Encrypted archive header', 'File names and sizes are hidden without the password (7z header encryption).', 'contents');
    const enc = ar.entries.filter((e) => e.encrypted);
    if (enc.length) add('medium', `${enc.length} encrypted entr${enc.length === 1 ? 'y' : 'ies'}`, 'Password-protected archives are used to get payloads past content scanning.', 'contents');
    const trav = ar.entries.filter((e) => e.pathWarnings && e.pathWarnings.length);
    for (const e of trav) add(e.pathWarnings.some((w) => /traversal|absolute|UNC|escapes|direction/.test(w)) ? 'high' : 'medium', `Unsafe archive entry: ${e.path}`, e.pathWarnings.join(', '), 'contents');
    const info = r.entryInfo || {};
    const execs = ar.entries.filter((e) => info[e.index] && ['executable', 'script', 'shortcut'].includes(info[e.index].family));
    if (execs.length) {
      // code a container type normally holds is an observation; executables / scripts next to documents,
      // shortcuts, launcher scripts and double extensions stay MEDIUM
      const { kind, expected, unexpected } = classifyCodeEntries(ar, (id && id.extension) || '', execs, info);
      const list = (l) => l.slice(0, 12).map((e) => e.path).join(', ') + (l.length > 12 ? `, and ${l.length - 12} more` : '');
      if (unexpected.length) add('medium', `${unexpected.length} executable / script entr${unexpected.length === 1 ? 'y' : 'ies'}`, list(unexpected), 'contents');
      if (expected.length) add('info', `${expected.length} code entr${expected.length === 1 ? 'y' : 'ies'} expected for ${kind.label}`, list(expected), 'contents');
    }
    const disg = ar.entries.filter((e) => info[e.index] && info[e.index].mismatch);
    for (const e of disg) add('high', `Disguised entry: ${e.path}`, `Content is ${info[e.index].type}.`, 'contents');
    // nested archives: total declared size across levels and nesting depth
    const nest = r.nested;
    if (nest && nest.sharedEntries) add('high', `${nest.sharedEntries} entries share the same data`, `${nest.sharedGroups} local header(s) referenced by several central-directory entries (overlapping entries): the archive expands to about ${fmt(nest.total)} from ${fmt((r.hashes && r.hashes.size) || 0)}.`, 'contents', undefined, 'zip-overlap');
    if (nest && (nest.archives || nest.sharedEntries)) {
      const ratio = nest.total / Math.max(1, (r.hashes && r.hashes.size) || 1);
      if (nest.archives && (nest.total > 1024 * 1048576 || ratio > 1000)) add('high', `Expands to about ${fmt(nest.total)} across ${nest.maxDepth} level${nest.maxDepth === 1 ? '' : 's'}`, `${nest.archives} nested archive(s); ${Math.round(ratio)}:1 overall${nest.partial ? '; accounting stopped at its budget, the real total can be larger' : ''}. A nested decompression bomb pattern.`, 'contents', undefined, 'nested-bomb');
      if (nest.archives >= 1000) add('medium', `${nest.archives} nested archives`, `Archives inside archives across ${nest.maxDepth} level${nest.maxDepth === 1 ? '' : 's'}.`, 'contents', undefined, 'nested-count');
      if (nest.maxDepth >= 10) add(nest.maxDepth >= 20 ? 'high' : 'medium', `Nesting depth ${nest.maxDepth}`, `${nest.archives} archive(s) inside archives. Deep nesting is used to exhaust scanners.`, 'contents', undefined, 'nested-depth');
    }
    // decompression bombs: by absolute size and by ratio (small bombs are nested or repeated)
    const bomb = ar.entries.filter((e) => e.csize > 0 && e.size / e.csize > 1000 && e.size > 50 * 1048576);
    const many = (list) => list.slice(0, 5).map((e) => `${e.path} (${Math.round(e.size / e.csize)}:1)`).join(', ') + (list.length > 5 ? `, and ${list.length - 5} more` : '');
    if (bomb.length > 3) add('high', `Extreme compression ratio in ${bomb.length} entries`, `${fmt(bomb.reduce((x, e) => x + e.size, 0))} from ${fmt(bomb.reduce((x, e) => x + e.csize, 0))}, a decompression bomb pattern: ${many(bomb)}.`, 'contents');
    else for (const e of bomb) add('high', `Extreme compression ratio: ${e.path}`, `${fmt(e.size)} from ${fmt(e.csize)} (${Math.round(e.size / e.csize)}:1), a decompression bomb pattern.`, 'contents');
    const ratio = ar.entries.filter((e) => !bomb.includes(e) && e.csize > 0 && e.size >= 1048576 && e.size / e.csize >= 200);
    if (ratio.length > 3) add('medium', `High compression ratio in ${ratio.length} entries`, `Normal data rarely compresses beyond 100:1: ${many(ratio)}.`, 'contents');
    else for (const e of ratio) add('medium', `High compression ratio: ${e.path}`, `${fmt(e.size)} from ${fmt(e.csize)} (${Math.round(e.size / e.csize)}:1). Normal data rarely compresses beyond 100:1.`, 'contents');
    const crcBad = ar.entries.filter((e) => info[e.index] && (info[e.index].warnings || []).some((w) => /CRC/i.test(w)));
    if (crcBad.length) add('medium', `CRC mismatch in ${crcBad.length} entr${crcBad.length === 1 ? 'y' : 'ies'}`, crcBad.slice(0, 5).map((e) => e.path).join(', '), 'contents');
    for (const w of ar.warnings || []) if (!/truncated gzip stream/i.test(w)) add('low', 'Archive warning', w, 'contents');
  }

  // images
  const img = r.image && !r.image.error ? r.image : null;
  if (img) {
    if (img.trailing) add('high', `${fmt(img.trailing.length)} of data after the end of the ${img.format}`, `Starts at ${hx(img.trailing.offset)}. Appended payloads and polyglots hide here.`, 'embedded', img.trailing.offset, `tail:${img.trailing.offset}`);
    if (img.badCrc) add('medium', `${img.badCrc} chunk(s) with a bad CRC`, 'The file was modified after it was written.', 'image');
    if (img.truncated) add('low', 'Image is truncated', 'The structure ends before its end marker.', 'image');
  }

  // embedded content
  const cv = r.carve && !r.carve.error ? r.carve : null;
  if (cv) {
    // a multi-member gzip is one file: its later members are not "embedded" and not trailing data
    const gz = id.container === 'gzip' || (r.archive && r.archive.kind === 'gzip') || /^gzip/i.test(id.type || '');
    const items = cv.items.filter((it) => !(gz && /GZIP/i.test(it.type)));
    for (const it of items) {
      // compressed blobs inside executables are usually resources or packed data of the program itself
      const container = cv.optedIn; // carving was requested on a format that legitimately contains files
      const exeCompressed = exe && /GZIP|ZLIB|ZSTD|XZ|BZIP|LZMA|PNG|JPEG|GIF|ICO|BMP/i.test(it.type);
      const sev = container || exeCompressed ? 'info' : /PE|ELF|Mach-O|LNK|OLE2/.test(it.type) ? 'high' : /ZIP|RAR|7Z|CAB|GZIP/.test(it.type) ? 'medium' : 'low';
      // one region = one finding: an appended ZIP is also the trailing data and the polyglot
      add(sev, `Embedded ${it.type} at ${hx(it.offset)}`, `${it.info}, ${fmt(it.length)}${it.truncated ? ' (truncated)' : ''}.`, 'embedded', it.offset, `region:${it.offset}`, true);
    }
    const tailIsMember = gz && cv.trailing && cv.trailing.length >= 2;
    const peTrail = exe && exe.kind === 'pe' ? exe.model.trailingRegions || [] : [];
    const tailKnown = cv.trailing && peTrail.some((t) => cv.trailing.offset >= t.offset && cv.trailing.offset < t.offset + t.size);
    if (cv.trailing && !img && !tailIsMember && !tailKnown && !(exe && exe.kind === 'pe' && (exe.model.overlaySize > 0 || exe.model.truncated))) add('medium', `${fmt(cv.trailing.length)} after the end of the ${cv.self ? cv.self.type : 'file structure'}`, `Starts at ${hx(cv.trailing.offset)}.`, 'embedded', cv.trailing.offset, `region:${cv.trailing.offset}`);
  }

  // scripts
  const sc = r.script && !r.script.error ? r.script : null;
  if (sc && (id.family === 'script' || /HTML/.test(id.type))) {
    for (const i of sc.indicators) if (i.severity !== 'low' || i.count > 3) add(i.severity, `${i.name}${i.count > 1 ? ` (${i.count})` : ''}`, i.hint, 'content');
    // a decoded command line (e.g. powershell -EncodedCommand) is shown as a finding with its text
    for (const L of (sc.layers || []).filter((x) => x.depth === 1 && x.text).slice(0, 3)) add('medium', L.kind === 'Deobfuscation' ? 'Deobfuscated script text' : 'Encoded command (decoded)', L.text.length > 300 ? `${L.text.slice(0, 300)}... (${L.text.length} characters)` : L.text, 'content');
    for (const b of sc.blobs) if (b.decoded.family === 'executable' || b.decoded.family === 'script' || b.decoded.text) add(b.decoded.family === 'executable' ? 'high' : 'medium', `${b.kind} blob decodes to ${b.decoded.type}`, `${b.length} characters at character ${b.offset}.`, 'content');
  }

  // entropy only matters for data with no known structure
  if (id.family === 'unknown' && r.entropy && r.entropy.overall >= 7.2 && r.hashes && r.hashes.size > 1024) add('medium', `Overall entropy ${r.entropy.overall.toFixed(2)}`, 'No known structure and near-random content: compressed or encrypted data.', 'entropy');

  const ah = r.analyzers && r.analyzers.apiHash && r.analyzers.apiHash.result;
  if (ah && ah.detected) add('high', (ah.finding && ah.finding.text) || 'API hashing', ah.result || '', 'an:apiHash');
  const sy = r.analyzers && r.analyzers.syscalls && r.analyzers.syscalls.result;
  if (sy && sy.detected) add(sy.finding ? sy.finding.severity : 'info', sy.finding ? sy.finding.text : 'System call stub module', sy.verdict || '', 'an:syscalls');
  // packet capture heuristics (cleartext authentication is reported as a fact; secrets are masked by the module)
  for (const x of (r.pcap && r.pcap.findings) || []) {
    const sev = SEV_ORDER[x.severity] !== undefined ? x.severity : 'info';
    add(sev, x.title, x.evidence || x.heuristic || '', 'pc-overview', undefined, `pcap:${x.id}:${x.title}`);
  }
  // disassembly observations: INFO only, one line per kind
  const dz = r.disasm && Array.isArray(r.disasm.findings) ? r.disasm.findings : [];
  if (dz.length) {
    const byKind = new Map();
    for (const o of dz) { if (!byKind.has(o.kind)) byKind.set(o.kind, []); byKind.get(o.kind).push(o); }
    for (const [k, list] of byKind) add('info', `Disassembly: ${String(k).replace(/_/g, ' ')}${list.length > 1 ? ` (${list.length})` : ''}`, list.some((o) => o.text) ? list.filter((o) => o.text).slice(0, 5).map((o) => JSON.stringify(o.text)).join(', ') : list[0].detail || '', 'disasm', undefined, `disasm:${k}`);
  }
  // analyzer findings: every analyzer's findings / anomalies (top level and per Mach-O slice) flow into this one model
  const lists = (res) => {
    const out = [];
    for (const k of ['findings', 'anomalies']) if (Array.isArray(res[k])) out.push(...res[k]);
    for (const a of res.arches || []) for (const k of ['findings', 'anomalies']) if (a && a.slice && Array.isArray(a.slice[k])) out.push(...a.slice[k].map((x) => ({ ...x, title: res.arches.length > 1 ? `${x.title} (${a.cpuName || a.slice.cpuName || 'slice'})` : x.title })));
    return out;
  };
  const rt = identifyRuntime(r);
  // the same fact reported by an analyzer and by this module shares one key
  const peM = exe && exe.kind === 'pe' ? exe.model : null;
  const factKey = (t, det2, rwx) => {
    if (rwx) return 'rwx-sections';
    if (/entry point.*(non-executable|writable|not executable)/i.test(t)) return 'ep-section';
    if (/executable section with no raw data|section .* empty on disk/i.test(t)) { const m = /section "([^"]+)"/i.exec(det2) || /section (\S+) is empty on disk/i.exec(t); return m ? `empty-exec:${m[1].toLowerCase()}` : undefined; }
    if (/overlay/i.test(t) && peM && peM.overlaySize > 0) return `region:${peM.overlayOffset}`;
    return undefined;
  };
  const peTableBad = exe && exe.kind === 'pe' && (exe.model.numSections > 96 || (!exe.model.truncated && (exe.model.sections || []).length < (exe.model.numSections || 0)));
  for (const [aid, a] of Object.entries(r.analyzers || {})) {
    const res = a && a.result;
    if (!res || typeof res !== 'object') continue;
    for (const x of lists(res)) {
      if (!x || typeof x !== 'object') continue;
      const raw = String(x.severity || x.level || 'info').toLowerCase();
      const sev = raw === 'critical' ? 'high' : raw === 'warning' ? 'medium' : raw;
      const t = String(x.title || x.message || '');
      const det2 = `${t} ${x.detail || ''} ${Array.isArray(x.evidence) ? x.evidence.join(' ') : x.evidence || ''}`;
      // runtime / known-benign adjustments
      if (peTableBad && aid !== 'driver' && /section|virtual size|raw size|entry point|overlay|packed|packer/i.test(t) && !/truncated|section table invalid/i.test(t)) continue; // derived from an invalid section table
      if (/TLS callback/i.test(t) && rt && RUNTIME_TLS.has(rt.id)) continue;
      if (/virtual size much larger than raw size/i.test(t) && rt && rt.id === 'go') continue; // Go .bss / .noptrbss
      if (/File truncated \(root cause\)/i.test(t)) { add('info', t, x.detail || '', `an:${aid}`, x.offset, 'truncated-notice'); continue; } // data-quality notice, not a threat
      if (/checksum mismatch/i.test(t) && !(exe && exe.kind === 'pe' && (exe.model.subsystem === 1 || exe.model.subsystemName === 'NATIVE'))) continue; // only meaningful for drivers / boot components // shown in PE details; standard for this runtime
      if (/timestamp is zero/i.test(t) && rt && rt.id === 'go') continue;
      if (/embedded .*(PE|executable).*overlay/i.test(t) && /offset 0x0\b/i.test(det2)) continue; // the file itself
      if (/High-entropy resource/i.test(t) && /\bMOFDATA\b|\bMOFRESOURCE\b|\bBINARY_MOF\b/i.test(det2)) continue; // compressed binary MOF by design
      if (/maps physical memory/i.test(t) && /NdisMMapIoSpace/.test(det2) && !/MmMapIoSpace\b|ZwMapViewOfSection|\\Device\\PhysicalMemory/.test(det2)) { add('info', t, 'NDIS miniport mapping its device registers (NdisMMapIoSpace).', `an:${aid}`); continue; }
      if (/icon location disguises/i.test(t)) { if (/shell32\.dll|imageres\.dll|explorer\.exe/i.test(det2)) continue; }
      const sevAdj = /icon location disguises/i.test(t) ? 'medium' : sev;
      if (sevAdj === 'info' && !(aid === 'email' || aid === 'msg')) continue;
      // the driver triage words the W+X INIT section (discardable init code) for drivers: keep its wording and level
      const rwx = /writable and executable section|section .* is writable and executable|sections? .*\bRWX\b/i.test(x.title || '') ? [null, 'all'] : null;
      const detail = String(x.detail || x.rationale || (Array.isArray(x.evidence) ? x.evidence.join(', ') : x.evidence) || '').replace(/^\s*HIGH RISK:\s*/i, '').replace(/\bHIGH RISK\b:?\s*/g, '');
      add(SEV_ORDER[sevAdj] !== undefined ? sevAdj : 'info', x.title || x.message || String(x), detail, `an:${aid}`, x.offset, factKey(t, det2, rwx), !!rwx && aid === 'driver');
    }
  }
  // one fact = one finding: same key (or same title) from several sources -> keep the preferred wording, else the most severe
  const byKey = new Map();
  for (const x of f) {
    const k = x.key || `title:${String(x.title).toLowerCase()}`;
    const cur = byKey.get(k);
    if (!cur || (x.prefer && !cur.prefer) || (!cur.prefer && !x.prefer && SEV_ORDER[x.severity] < SEV_ORDER[cur.severity])) byKey.set(k, x);
  }
  // many findings of one kind (e.g. 25 "Embedded PE at 0x..."): one row with a count and the offsets
  const kinds = new Map();
  for (const x of byKey.values()) {
    const norm = `${x.severity}|${String(x.title).replace(/\b0x[0-9a-f]+\b/gi, '#').replace(/\b\d+\b/g, '#')}`;
    if (!kinds.has(norm)) kinds.set(norm, []);
    kinds.get(norm).push(x);
  }
  const out = [];
  for (const list of kinds.values()) {
    if (list.length <= 3) { out.push(...list); continue; }
    const head = list[0];
    const where = list.map((x) => (/\b0x[0-9a-f]+\b/i.exec(x.title) || [])[0]).filter(Boolean);
    out.push({ ...head, title: `${String(head.title).replace(/\s+at\s+0x[0-9a-f]+\b/i, '')} (${list.length})`, detail: where.length ? `at ${where.join(', ')}` : head.detail, count: list.length });
  }
  return out.map(({ key, prefer, ...x }) => ({ ...x, title: safeText(String(x.title || '').replace(/^[a-z]/, (c) => c.toUpperCase())), detail: typeof x.detail === 'string' ? safeText(x.detail) : x.detail, group: groupOf(x) })).sort((a, b) => SEV_ORDER[a.severity] - SEV_ORDER[b.severity]);
}

/** Finding group for the summary bar: structure / signature / behavior / content. */
export const FINDING_GROUPS = ['behavior', 'content', 'signature', 'structure'];
function groupOf(x) {
  const t = String(x.title || '');
  if (/sign|certificate|code page hash|authenticode|notari/i.test(t) || x.tab === 'an:authenticode') return 'signature';
  if (x.tab === 'caps' || /^an:(driver|apiHash|syscalls|dotnet)$/.test(x.tab || '') || x.tab === 'disasm' || /inject|persistence|keylog|anti-debug|token|download|execut(e|ion) of|cleartext|port scan|tunnel/i.test(t)) return 'behavior';
  if (['embedded', 'contents', 'content', 'image', 'entropy'].includes(x.tab) || /^an:(iocs|xor|crypto|office|pdf|email|msg|lnk|onenote)$/.test(x.tab || '') || /^pc-/.test(x.tab || '')) return 'content';
  return 'structure';
}
