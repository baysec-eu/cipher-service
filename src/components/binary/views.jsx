// Tab bodies of the File analyzer. Each receives the node results `r` and a
// context `cx` = { bytes, node, goHex(offset, length), openChild(bytes, name, source),
// setTab(key), client, opts }.
import React, { useMemo, useState, useEffect } from 'react';
import { Download, ExternalLink, FolderOpen, Lock, Info } from 'lucide-react';
import {
  KV, Section, Note, Pending, ErrorBox, Chip, DataTable, TextBlock, EntropyBar, Perm, Offset, CopyBtn,
  formatSize, hexOf, num, download, GenericValue, safeText, sevLabel, usePhoneWidth,
} from './ui.jsx';
import { ApiChip, ApiDetail } from './WinApi.jsx';
import { SendToMenu } from '../shared/index.js';
import { requiredCompleteness, capabilityFindings, unverifiedText } from '../../lib/binary/capSeverity.js';

/** One classification of trailing PE regions for every view (Overview, Hex, Embedded, Identification). */
export function regionKind(r, off) {
  const pe = r.exe && r.exe.kind === 'pe' ? r.exe.model : null;
  if (!pe || off == null) return null;
  const t = (pe.trailingRegions || []).find((x) => off >= x.offset && off < x.offset + x.size);
  return t ? (t.kind === 'symbols' ? 'COFF symbol / string table' : t.kind === 'certificate' ? 'certificate table' : t.kind) : null;
}

// --- helpers ----------------------------------------------------------------

export function sectionsOf(r) {
  const exe = r.exe && !r.exe.error ? r.exe : null;
  if (!exe) return [];
  const m = exe.model;
  if (exe.kind === 'pe') return (m.sections || []).filter((s) => s.rawSize > 0).map((s) => ({ name: s.name || '(unnamed)', from: s.rawPointer, to: s.rawPointer + s.rawSize }));
  if (exe.kind === 'elf') return (m.sections || []).filter((s) => num(s.size) > 0 && s.typeName !== 'NOBITS' && s.name).map((s) => ({ name: s.name, from: num(s.offset), to: num(s.offset) + num(s.size) }));
  if (exe.kind === 'macho') {
    const slices = m.fat ? (m.arches || []).map((a) => a.slice && { ...a.slice, base: num(a.offset) }).filter(Boolean) : [{ ...m, base: 0 }];
    const out = [];
    for (const s of slices) for (const g of s.segments || []) if (num(g.filesize) > 0) out.push({ name: `${slices.length > 1 ? `${s.cpuName} ` : ''}${g.name}`, from: s.base + num(g.fileoff), to: s.base + num(g.fileoff) + num(g.filesize) });
    return out;
  }
  return [];
}

export function sectionLocator(r) {
  const secs = sectionsOf(r).slice().sort((a, b) => a.from - b.from);
  const pe = r.exe && r.exe.kind === 'pe' ? r.exe.model : null;
  return (off) => {
    let best = null;
    for (const s of secs) { if (s.from > off) break; if (off < s.to) best = s; }
    if (best) return best.name;
    if (pe && pe.overlaySize > 0 && off >= pe.overlayOffset) return 'overlay';
    if (secs.length && off < secs[0].from) return 'headers';
    return '';
  };
}

const ATTACK = [
  [/process injection/i, 'T1055', 'Process Injection'], [/registry run/i, 'T1547.001', 'Registry Run Keys'],
  [/service\/scheduled/i, 'T1543.003', 'Windows Service'], [/anti-debug/i, 'T1622', 'Debugger Evasion'],
  [/anti-vm/i, 'T1497', 'Virtualization/Sandbox Evasion'], [/networking/i, 'T1071', 'Application Layer Protocol'],
  [/dynamic api/i, 'T1027.007', 'Dynamic API Resolution'], [/keylogging/i, 'T1056.001', 'Keylogging'],
  [/screen \/ clipboard/i, 'T1113', 'Screen Capture'], [/privilege \/ token/i, 'T1134', 'Access Token Manipulation'],
  [/discovery/i, 'T1082', 'System Information Discovery'], [/cryptography/i, 'T1027', 'Obfuscated Files or Information'],
  [/filesystem/i, 'T1105', 'Ingress Tool Transfer'], [/process\/thread/i, 'T1057', 'Process Discovery'],
];
const attackFor = (tag) => { const h = ATTACK.find(([re]) => re.test(tag)); return h ? { id: h[1], name: h[2], url: `https://attack.mitre.org/techniques/${h[1].replace('.', '/')}/` } : null; };

// --- Overview ---------------------------------------------------------------

export function OverviewTab({ r, cx }) {
  const id = r.ident;
  const exe = r.exe && !r.exe.error ? r.exe : null;
  const det = r.detection && !r.detection.error ? r.detection : null;
  let exeRows = [];
  if (exe && exe.kind === 'pe') {
    const pe = exe.model;
    const epSec = (pe.sections || []).find((s) => pe.entryPoint >= s.virtualAddress && pe.entryPoint < s.virtualAddress + Math.max(s.virtualSize, s.rawSize));
    exeRows = [
      ['Format', `${pe.format}${pe.isDotNet ? ' (.NET)' : ''}`], ['Machine', `${pe.machineName} (${hexOf(pe.machine)})`], ['Subsystem', pe.subsystemName],
      ['Compiled', pe.timeDateStamp ? `${new Date(pe.timeDateStamp * 1000).toISOString().replace('.000Z', 'Z')} (declared, can be forged)` : 'not set'],
      ['Linker', pe.linkerVersion], ['Entry point', pe.entryPoint == null ? 'unknown (beyond the end of the file)' : `RVA ${hexOf(pe.entryPoint)}${epSec ? ` in ${epSec.name}` : ''}`], ['Image base', hexOf(pe.imageBase)],
      ['Size of image', `${pe.sizeOfImage} bytes`], ['File characteristics', (pe.fileCharFlags || []).join(', ') || '-'], ['DLL characteristics', (pe.dllCharFlags || []).join(', ') || '-'],
      ['Imports', (pe.truncated || pe.importError) && !(pe.imports || []).length ? `unknown - ${pe.importError || 'the import directory is beyond the end of the file'}` : `${(pe.imports || []).reduce((a, i) => a + i.funcs.length, 0)} functions from ${(pe.imports || []).length} libraries`],
      ['Exports', pe.exports && (pe.exports.entries || []).length ? `${pe.exports.entries.length}${(pe.exports.forwarders || []).length ? ` (${pe.exports.forwarders.length} forwarded)` : ''}${pe.exports.dllName ? `, ${pe.exports.dllName}` : ''}` : 'none'],
      ['ReadyToRun', pe.r2rMachine ? `precompiled native code for ${pe.r2rMachine.os || 'Windows'} (machine ${hexOf(pe.r2rMachine.machine)}${pe.r2rMachine.raw !== pe.r2rMachine.machine ? `, stored as ${hexOf(pe.r2rMachine.raw)}` : ''})` : ''],
      ['After the sections', (pe.trailingRegions || []).map((t) => `${t.kind === 'symbols' ? 'COFF symbol / string table' : t.kind === 'certificate' ? 'certificate table' : t.kind} (${formatSize(t.size)})`).join(', ')],
      ['Overlay', pe.truncated ? 'unknown (file truncated)' : pe.overlaySize > 0 ? <span><Offset value={pe.overlayOffset} onGo={cx.goHex} />{` ${formatSize(pe.overlaySize)}`}</span> : 'none'],
      ['Rich header', pe.rich ? `${pe.rich.entries.length} tool entries` : 'not present'],
    ];
  } else if (exe && exe.kind === 'elf') {
    const m = exe.model;
    exeRows = [['Class', m.class], ['Endianness', m.endian], ['OS / ABI', m.osabiName], ['Type', m.typeName], ['Machine', m.machineName], ['Entry point', hexOf(m.entry)],
      ['Segments', String((m.segments || []).length)], ['Sections', String((m.sections || []).length)], ['Needed libraries', (m.needed || []).length ? m.needed.join(', ') : m.interpreter ? `none (dynamic loader ${m.interpreter}, no needed libraries: static-PIE style)` : 'none (statically linked)'], ['Dynamic symbols', String((m.dynSymbols || []).length)]];
  } else if (exe && exe.kind === 'macho') {
    const m = exe.model;
    const slices = m.fat ? (m.arches || []).map((a) => a.slice).filter(Boolean) : [m];
    exeRows = [['Layout', m.fat ? `Universal binary, ${m.nArch} architectures` : 'Single architecture']];
    // architecture names with subtype (arm64e) from the deep module when it has run
    const deepArch = r.analyzers && r.analyzers.machoDeep && r.analyzers.machoDeep.result && r.analyzers.machoDeep.result.arches;
    slices.forEach((s, si) => {
      const an = (deepArch && deepArch[si] && deepArch[si].cpu) || s.cpuName;
      exeRows.push([an, `${s.class}, ${s.filetypeName}, ${s.ncmds} load commands`]);
      if (s.uuid) exeRows.push([`${an} UUID`, s.uuid]);
      exeRows.push([`${s.cpuName} libraries`, (s.dylibs || []).map((d) => d.name).join(', ') || 'none']);
    });
  }
  return (
    <>
      {cx.disassembleAsShellcode && <div className="fa-toolbar"><button type="button" className="fa-copy" onClick={cx.disassembleAsShellcode} title="Decode the bytes as machine code (x64 / x86 / ARM64)">Disassemble as shellcode</button></div>}
      <Section title="Identification">
        <KV rows={[
          ['Type', id.type], ['Family', id.family], ['MIME', id.mime], ['Recognised by', id.how || id.detail],
          ['Detail', id.how && id.detail ? id.detail : ''], ['Language', id.language], ['Encoding', id.textEncoding],
          ['Name extension', id.extension ? `.${id.extension}${id.extensions && id.extensions.length && !id.extensions.includes(id.extension) ? ` (expected ${id.extensions.filter(Boolean).map((e) => `.${e}`).join(', ')})` : ''}` : '(none)'],
          ['Confidence', id.confidence],
          ...((id.secondary || []).map((s, i) => { const reg = regionKind(r, s.offset); return [i === 0 ? 'Also found' : '', <span key={i}>{reg && /^(Unidentified|Overlay)/i.test(s.type) ? reg : s.type} <Offset value={s.offset} onGo={cx.goHex} />{s.length ? ` ${formatSize(s.length)}` : ''}{s.how ? ` - ${String(s.how).replace(/\s*\(overlay\)/i, reg ? ` (${reg})` : ' (overlay)')}` : ''}</span>]; })),
        ]} />
      </Section>
      {exeRows.length > 0 && <Section title="Executable"><KV rows={exeRows} /></Section>}
      {exe && (
        <Section title="Toolchain">
          {!det ? <Pending /> : det.findings.length === 0 ? <Note>No packer or compiler marker matched.</Note> : (
            <div className="fa-detect">
              {det.findings.map((p, i) => (
                <div key={i} className={`fa-detect-row ${p.kind === 'packer' ? 'danger' : ''}`}>
                  <strong>{p.name}</strong><Chip>{p.kind}</Chip><Chip>{p.confidence}</Chip>
                  {Array.isArray(p.details) && p.details.length ? (
                    <ul className="fa-detect-ev">{p.details.map((d, k) => <li key={k}>{typeof d === 'string' ? d : <>{d.text || d.evidence || JSON.stringify(d)}{d.confidence ? <span className="fa-dim">{` (${d.confidence})`}</span> : null}</>}</li>)}</ul>
                  ) : <span>{p.evidence}</span>}
                  {typeof p.offset === 'number' && <Offset value={p.offset} onGo={cx.goHex} />}
                </div>
              ))}
            </div>
          )}
        </Section>
      )}
    </>
  );
}

// --- Sections ---------------------------------------------------------------

function SectionDetail({ from, to, cx, r }) {
  const strings = (r.strings && Array.isArray(r.strings) ? r.strings : []).filter((s) => s.offset >= from && s.offset < to);
  const blocks = useMemo(() => {
    const out = [];
    const bs = Math.max(64, Math.ceil((to - from) / 400));
    for (let i = from; i < to; i += bs) {
      const c = new Uint32Array(256);
      const e = Math.min(to, i + bs);
      for (let k = i; k < e; k++) c[cx.bytes[k]]++;
      let h = 0;
      for (let v = 0; v < 256; v++) if (c[v]) { const p = c[v] / (e - i); h -= p * Math.log2(p); }
      out.push(h);
    }
    return { out, bs };
  }, [from, to, cx.bytes]);
  const first = cx.bytes.subarray(from, Math.min(to, from + 256));
  const dump = [];
  for (let i = 0; i < first.length; i += 16) {
    const row = first.subarray(i, i + 16);
    dump.push(`${(from + i).toString(16).padStart(8, '0')}  ${Array.from(row, (x) => x.toString(16).padStart(2, '0')).join(' ').padEnd(47)}  ${Array.from(row, (x) => (x >= 32 && x < 127 ? String.fromCharCode(x) : '.')).join('')}`);
  }
  return (
    <div className="fa-secdetail">
      <div className="fa-secdetail-grid">
        <div>
          <div className="fa-mini-head">First {first.length} bytes <button type="button" className="fa-copy" onClick={() => cx.goHex(from, to - from)}>Open in hex view</button></div>
          <pre className="fa-pre">{dump.join('\n') || '(empty)'}</pre>
        </div>
        <div>
          <div className="fa-mini-head">Entropy across the section ({blocks.bs}-byte blocks)</div>
          <EntropyChart blocks={blocks.out} blockSize={blocks.bs} total={to - from} base={from} bands={[]} onPick={(off) => cx.goHex(off)} small />
        </div>
      </div>
      <div className="fa-mini-head">Strings in this section <span className="fa-count-badge">{strings.length}</span></div>
      {strings.length ? <DataTable rows={strings} maxHeight={260} columns={[
        { key: 'offset', label: 'Offset', width: '7rem', mono: true, render: (s) => <Offset value={s.offset} onGo={cx.goHex} /> },
        { key: 'kind', label: 'Enc', width: '4rem' },
        { key: 'text', label: 'String', mono: true },
      ]} /> : <Note>{r.strings ? 'No strings with the current minimum length.' : 'Strings are not extracted for this file type.'}</Note>}
    </div>
  );
}

export function SectionsTab({ r, cx }) {
  const [open, setOpen] = useState(null);
  const exe = r.exe;
  if (!exe || exe.error) return <ErrorBox>{exe ? exe.error : 'No section table.'}</ErrorBox>;
  const m = exe.model;
  if (exe.kind === 'pe') {
    return (
      <>
        <DataTable
          rows={(m.sections || []).map((s, i) => ({ ...s, i }))}
          filterable={false}
          rowClass={(s) => `${s.perm === 'RWX' || s.entropy >= 7.2 ? 'flag' : ''} ${open === s.i ? 'open' : ''}`}
          onRowClick={(s) => setOpen(open === s.i ? null : s.i)}
          columns={[
            { key: 'name', label: 'Name', width: '9rem', mono: true, title: 'Click a row for bytes, entropy and strings of the section', render: (s) => <span title={s.rawName ? `stored as ${s.rawName} (long name from the COFF string table)` : undefined}>{s.name || '(unnamed)'}{s.rawName ? <span className="fa-dim">{` ${s.rawName}`}</span> : null}</span> },
            { key: 'virtualAddress', label: 'Virtual address', mono: true, render: (s) => hexOf(s.virtualAddress) },
            { key: 'virtualSize', label: 'Virtual size', align: 'right' },
            { key: 'rawPointer', label: 'Raw offset', mono: true, render: (s) => <Offset value={s.rawPointer} onGo={(o) => cx.goHex(o, s.rawSize)} /> },
            { key: 'rawSize', label: 'Raw size', align: 'right' },
            { key: 'perm', label: 'Access', width: '5rem', render: (s) => <Perm value={s.perm} /> },
            { key: 'entropy', label: 'Entropy', width: 'minmax(9rem, 1.4fr)', render: (s) => <EntropyBar value={s.entropy} /> },
          ]}
        />
        {open !== null && m.sections[open] && m.sections[open].rawSize > 0 && <SectionDetail from={m.sections[open].rawPointer} to={Math.min(cx.bytes.length, m.sections[open].rawPointer + m.sections[open].rawSize)} cx={cx} r={r} />}
      </>
    );
  }
  if (exe.kind === 'elf') {
    return (
      <>
        <Section title="Segments" count={(m.segments || []).length}>
          <DataTable rows={m.segments || []} filterable={false} rowClass={(s) => (/W/.test(s.perm) && /X/.test(s.perm) ? 'flag' : '')} columns={[
            { key: 'typeName', label: 'Type', mono: true }, { key: 'offset', label: 'Offset', mono: true, render: (s) => <Offset value={s.offset} onGo={(o) => cx.goHex(o, num(s.filesz))} />, sort: (s) => num(s.offset) },
            { key: 'vaddr', label: 'Virtual address', mono: true, render: (s) => hexOf(s.vaddr), sort: (s) => num(s.vaddr) }, { key: 'filesz', label: 'File size', align: 'right', render: (s) => num(s.filesz), sort: (s) => num(s.filesz) },
            { key: 'memsz', label: 'Memory size', align: 'right', render: (s) => num(s.memsz), sort: (s) => num(s.memsz) }, { key: 'perm', label: 'Access', render: (s) => <Perm value={s.perm} /> },
          ]} />
        </Section>
        <Section title="Sections" count={(m.sections || []).length}>
          <DataTable rows={(m.sections || []).map((s, i) => ({ ...s, i }))} rowClass={(s) => `${s.entropy >= 7.2 && num(s.size) > 512 ? 'flag' : ''} ${open === s.i ? 'open' : ''}`} onRowClick={(s) => setOpen(open === s.i ? null : s.i)} columns={[
            { key: 'name', label: 'Name', mono: true, render: (s) => s.name || '(null)' }, { key: 'typeName', label: 'Type' }, { key: 'flags', label: 'Flags' },
            { key: 'offset', label: 'Offset', mono: true, render: (s) => <Offset value={s.offset} onGo={(o) => cx.goHex(o, num(s.size))} />, sort: (s) => num(s.offset) },
            { key: 'size', label: 'Size', align: 'right', render: (s) => num(s.size), sort: (s) => num(s.size) },
            { key: 'entropy', label: 'Entropy', width: 'minmax(9rem, 1.4fr)', render: (s) => <EntropyBar value={s.entropy || 0} /> },
          ]} />
        </Section>
        {open !== null && m.sections[open] && m.sections[open].typeName !== 'NOBITS' && num(m.sections[open].size) > 0 && <SectionDetail from={num(m.sections[open].offset)} to={Math.min(cx.bytes.length, num(m.sections[open].offset) + num(m.sections[open].size))} cx={cx} r={r} />}
      </>
    );
  }
  const slices = m.fat ? (m.arches || []).map((a) => a.slice && { ...a.slice, base: num(a.offset) }).filter(Boolean) : [{ ...m, base: 0 }];
  return slices.map((s, si) => (
    <React.Fragment key={si}>
      <Section title={`${s.cpuName} segments`} count={(s.segments || []).length}>
        <DataTable rows={s.segments || []} filterable={false} rowClass={(g) => (/w/i.test(g.prot) && /x/i.test(g.prot) ? 'flag' : '')} columns={[
          { key: 'name', label: 'Segment', mono: true }, { key: 'vmaddr', label: 'VM address', mono: true, render: (g) => hexOf(g.vmaddr), sort: (g) => num(g.vmaddr) },
          { key: 'vmsize', label: 'VM size', mono: true, render: (g) => hexOf(g.vmsize), sort: (g) => num(g.vmsize) },
          { key: 'fileoff', label: 'File offset', mono: true, render: (g) => <Offset value={s.base + num(g.fileoff)} onGo={(o) => cx.goHex(o, num(g.filesize))} />, sort: (g) => num(g.fileoff) },
          { key: 'filesize', label: 'File size', mono: true, render: (g) => hexOf(g.filesize), sort: (g) => num(g.filesize) },
          { key: 'prot', label: 'Access', render: (g) => <Perm value={String(g.prot).replace(/-/g, '').toUpperCase() || '-'} /> }, { key: 'nsects', label: 'Sections', align: 'right' },
        ]} />
      </Section>
      <Section title={`${s.cpuName} sections`} count={(s.sections || []).length}>
        <DataTable rows={s.sections || []} columns={[
          { key: 'segment', label: 'Segment', mono: true }, { key: 'section', label: 'Section', mono: true },
          { key: 'addr', label: 'Address', mono: true, render: (c) => hexOf(c.addr), sort: (c) => num(c.addr) }, { key: 'size', label: 'Size', mono: true, render: (c) => hexOf(c.size), sort: (c) => num(c.size) },
        ]} />
      </Section>
    </React.Fragment>
  ));
}

// --- Imports ----------------------------------------------------------------

export function ImportsTab({ r }) {
  const [q, setQ] = useState('');
  const [pick, setPick] = useState(null); // { name, module, group }
  const exe = r.exe && !r.exe.error ? r.exe : null;
  // name (lowercase) -> { signal, why } from the suspicious-API list (PE / ELF / Mach-O)
  const tagged = useMemo(() => {
    const map = new Map();
    const rank = { high: 0, medium: 1, low: 2 };
    for (const a of (r.suspicious && r.suspicious.apis) || []) {
      const k = String(a.name).toLowerCase();
      const cur = map.get(k);
      if (!cur || (rank[a.signal] ?? 3) < (rank[cur.signal] ?? 3)) map.set(k, { signal: a.signal, why: a.capability });
    }
    if (!map.size) for (const g of (r.caps && r.caps.groups) || []) for (const it of g.items) map.set(it.api, { signal: 'medium', why: g.tag });
    return map;
  }, [r.suspicious, r.caps]);
  if (!exe) return null;
  const m = exe.model;
  let groups = [];
  const pd = r.analyzers && r.analyzers.peDeep && r.analyzers.peDeep.result;
  const ordName = new Map(((pd && pd.ordinalImports) || []).filter((o) => o.name).map((o) => [`${String(o.dll).toLowerCase()}#${o.ordinal}`, o.name]));
  const win = exe.kind === 'pe';
  if (exe.kind === 'pe') groups = (m.imports || []).map((i) => ({ lib: i.dll, funcs: i.funcs.map((x) => x.name || (ordName.get(`${String(i.dll).toLowerCase()}#${x.ordinal}`) ? `${ordName.get(`${String(i.dll).toLowerCase()}#${x.ordinal}`)} (ordinal ${x.ordinal})` : `ordinal ${x.ordinal}`)) }));
  else if (exe.kind === 'elf') groups = [{ lib: 'Needed libraries', funcs: m.needed || [] }, { lib: 'Dynamic symbols', funcs: (m.dynSymbols || []).map(String) }];
  else {
    const slices = m.fat ? (m.arches || []).map((a) => a.slice).filter(Boolean) : [m];
    groups = slices.map((s) => ({ lib: `${s.cpuName} linked libraries`, funcs: (s.dylibs || []).map((d) => d.name + (d.weak ? ' (weak)' : '')) }));
  }
  const qq = q.trim().toLowerCase();
  const shown = groups.map((g) => ({ ...g, funcs: qq ? g.funcs.filter((x) => x.toLowerCase().includes(qq) || g.lib.toLowerCase().includes(qq)) : g.funcs })).filter((g) => g.funcs.length || !qq);
  const exportsList = exe.kind === 'pe' && m.exports ? (m.exports.entries || (m.exports.names || []).map((n) => ({ name: n }))) : [];
  // ELF: every symbol table from the deep module (.symtab, .dynsym); Mach-O: imports, exports and the symbol table
  const symRows = [];
  if (exe.kind === 'elf') {
    const ds = r.analyzers && r.analyzers.elfDeep && r.analyzers.elfDeep.result && r.analyzers.elfDeep.result.symbols;
    for (const t of (ds && ds.tables) || []) for (const x of t.symbols || []) if (x.name) symRows.push({ k: symRows.length, table: t.section || t.kind, name: x.demangled || x.name, raw: x.name, type: x.type, bind: x.bind, where: x.section, value: x.value });
  } else if (exe.kind === 'macho') {
    const md = r.analyzers && r.analyzers.machoDeep && r.analyzers.machoDeep.result;
    for (const a of (md && md.arches) || []) {
      const sl = a.slice || {};
      const tag = (md.arches.length > 1 ? `${a.cpuName || ''} ` : '');
      for (const x of sl.imports || []) symRows.push({ k: symRows.length, table: `${tag}import`, name: x.demangled || x.name, raw: x.name, type: 'import', bind: x.weak ? 'weak' : '', where: x.library, value: '' });
      for (const x of sl.exports || []) symRows.push({ k: symRows.length, table: `${tag}export`, name: x.demangled || x.name, raw: x.name, type: x.kind, bind: '', where: '', value: x.address });
      for (const x of (sl.symbols && sl.symbols.symbols) || []) symRows.push({ k: symRows.length, table: `${tag}symtab`, name: x.demangled || x.name, raw: x.name, type: x.kind, bind: x.external ? 'external' : 'local', where: x.section || (x.undefined ? 'undefined' : ''), value: x.value });
    }
  }
  const all = shown.map((g) => `${g.lib}\n${g.funcs.map((x) => `  ${x}`).join('\n')}`).join('\n');
  return (
    <>
      <div className="fa-toolbar">
        <input className="fa-input" placeholder="Filter libraries and functions" value={q} onChange={(e) => setQ(e.target.value)} aria-label="Filter imports" />
        <span className="fa-count">{shown.reduce((a, g) => a + g.funcs.length, 0)} functions in {shown.length} groups</span>
        {tagged.size > 0 && <span className="fa-legend">signal: <span className="fa-chip sig-high">high</span> <span className="fa-chip sig-medium">medium</span> <span className="fa-chip sig-low">low</span></span>}
        <CopyBtn small text={all} label="Copy" />
      </div>
      {shown.length === 0 && <Note>No imports.</Note>}
      {shown.map((g) => (
        <div key={g.lib} className="fa-lib">
          <div className="fa-lib-head"><code>{g.lib}</code><span>{g.funcs.length}</span></div>
          <div className="fa-chips">
            {g.funcs.map((fn, i) => {
              const plain = String(fn).replace(/ \(ordinal \d+\)$/, '');
              const tag = tagged.get(String(fn).toLowerCase()) || tagged.get(plain.toLowerCase());
              const tone = tag ? `sig-${tag.signal}` : '';
              const why = tag ? `${tag.why} (${tag.signal} signal)` : undefined;
              if (!win || /^ordinal \d+$/.test(fn)) return <span key={i} className={`fa-chip ${tone}`} title={why}>{fn}</span>;
              const active = pick && pick.group === g.lib && pick.name === plain;
              return <ApiChip key={i} name={plain} module={g.lib} tone={tone} title={why} active={active} onPick={(p) => setPick(p ? { ...p, group: g.lib } : null)} />;
            })}
          </div>
          {pick && pick.group === g.lib && <ApiDetail name={pick.name} module={pick.module} onClose={() => setPick(null)} />}
        </div>
      ))}
      {symRows.length > 0 && (
        <Section title="Symbol tables" count={symRows.length}>
          <DataTable rows={symRows} rowKey={(x) => x.k} placeholder="Filter symbols (name, type, section, library)" columns={[
            { key: 'table', label: 'Table', width: '7.5rem' },
            { key: 'name', label: 'Name', mono: true, width: 'minmax(14rem, 3fr)', render: (x) => <span className="fa-ellip" title={x.raw && x.raw !== x.name ? `${x.name}\n${x.raw}` : x.name}>{x.name}</span>, sort: (x) => x.name },
            { key: 'type', label: 'Type', width: '7rem' }, { key: 'bind', label: 'Binding', width: '7rem' },
            { key: 'where', label: 'Section / library', width: 'minmax(8rem, 1.5fr)', render: (x) => <span className="fa-ellip" title={x.where}>{x.where}</span> },
            { key: 'value', label: 'Value', mono: true, width: '9rem' },
          ]} />
        </Section>
      )}
      {exportsList.length > 0 && (
        <Section title={`Exports${m.exports.dllName ? ` (${m.exports.dllName})` : ''}`} count={exportsList.length}>
          <DataTable rows={exportsList.map((x, i) => ({ ...x, i }))} rowKey={(x) => x.i} filterable={exportsList.length > 10} placeholder="Filter exports" columns={[
            { key: 'ordinal', label: 'Ordinal', width: '6rem', align: 'right' },
            { key: 'rva', label: 'RVA', width: '8rem', mono: true, render: (x) => (x.rva != null ? hexOf(x.rva) : ''), sort: (x) => x.rva ?? -1 },
            { key: 'name', label: 'Name', mono: true, width: 'minmax(12rem, 2fr)', render: (x) => (x.name ? <span className="fa-ellip" title={x.name}>{x.name}</span> : <span className="fa-dim">(no name, ordinal only)</span>), sort: (x) => x.name || '' },
            { key: 'forwarder', label: 'Forwarded to', mono: true, width: 'minmax(10rem, 1.5fr)', render: (x) => (x.forwarder ? <span className="fa-warn-text">{x.forwarder}</span> : '') },
          ]} />
        </Section>
      )}
    </>
  );
}

// --- Capabilities -----------------------------------------------------------

const SIG_RANK = { high: 0, medium: 1, low: 2 };
const techUrl = (t) => `https://attack.mitre.org/techniques/${String(t.id).replace('.', '/')}/`;
const SigChip = ({ c }) => <span className={`fa-chip sig-${c.signal}`} title={c.benignRate != null ? `Seen in ${c.benignRate}% of benign files` : undefined}>{`${c.signal} signal`}</span>;
const TechChip = ({ t }) => (t ? <a href={techUrl(t)} target="_blank" rel="noopener noreferrer" className="fa-tag link" title={`MITRE ATT&CK: ${t.name}`}>{t.id}</a> : null);
const API_EVIDENCE = new Set(['import', 'delay-import', 'ordinal']);

function EvidenceChips({ list, pick, setPick, owner }) {
  const seen = new Set();
  return (
    <div className="fa-chips">{(list || []).filter((e) => { const k = `${e.kind}|${e.name}`; if (seen.has(k)) return false; seen.add(k); return true; }).map((e, i) => (API_EVIDENCE.has(e.kind)
      ? <ApiChip key={i} name={e.name} module={e.module || undefined} tone={e.kind === 'import' ? '' : 'dim'} title={e.kind === 'import' ? `imported from ${e.module}` : `${e.kind}${e.module ? ` from ${e.module}` : ''}`} active={pick && pick.owner === owner && pick.name === e.name} onPick={(p) => setPick(p ? { ...p, owner } : null)} />
      : <span key={i} className="fa-chip dim" title={`${e.name} (found as a string)`}>{e.name}</span>))}</div>
  );
}

// MalAPI link for the function whose WinAPI details are open (only the function name goes in the link)
function MalApiLink({ refs, name }) {
  const base = String(name || '').replace(/[AW]$/, '');
  const x = (refs || []).find((r) => r.api === name || r.api === base || String(r.url).endsWith(`/${name}`));
  if (!x) return null;
  return <a href={x.url} target="_blank" rel="noopener noreferrer" className="fa-rep fa-cap-ref" title={`Opens malapi.io; only the function name (${x.api}) is in the link`}>MalAPI: {x.api}<ExternalLink size={9} /></a>;
}

function CapCard({ c, pick, setPick, st, rt, uv, cx, lv }) {
  const missing = (c.missing || []).map((m) => (typeof m === 'string' ? m : m.role || m.name || JSON.stringify(m)));
  const tip = [c.note, missing.length ? `Missing: ${missing.join(', ')}` : '', c.benignRate != null ? `Seen in ${c.benignRate}% of benign files.` : ''].filter(Boolean).join('\n\n');
  const seq = c.kind === 'sequence' && (c.steps || []).length > 0;
  const open = pick && pick.owner === c.id;
  return (
    <div className={`fa-cap sig-${c.signal} ${seq ? 'seq' : ''}`}>
      <div className="fa-cap-head">
        <strong>{c.capability}{tip && <span className="fa-info" title={tip} tabIndex={0} role="img" aria-label={tip}><Info size={12} /></span>}</strong>
        <span className="fa-cap-tags">{st === 'explained' && <span className={`fa-chip ${uv ? 'warn' : ''}`} title={uv ? unverifiedText(uv) : rt ? `Runtime proven by: ${rt.evidence}` : undefined}>{`explained by ${rt ? rt.label : 'the runtime'}${uv ? ', unverified' : ''}`}</span>}{c.kind === 'sequence' && (c.steps || []).length ? (() => { const q = requiredCompleteness(c); return <span className="fa-chip" title={c.completeness ? `${c.completeness} including optional steps` : undefined}>{`${q.present}/${q.total} required`}</span>; })() : c.completeness && <span className="fa-chip">{c.completeness}</span>}{c.kind === 'sequence' && lv && lv !== 'info' ? <span className={`fa-chip sig-${lv}`} title="Risk (same level as the findings list)">{`${sevLabel(lv)} risk`}</span> : <SigChip c={c} />}<TechChip t={c.technique} /></span>
      </div>
      {seq ? (
        <ol className="fa-chain">{c.steps.map((st, i) => (
          <li key={i} className={st.present ? 'ok' : 'miss'} title={st.present ? undefined : `Missing. Any of: ${(st.alternatives || []).join(', ')}`}>
            <span className="fa-chain-n">{i + 1}</span>
            <span className="fa-chain-role">{st.role}{st.required === false ? ' (optional)' : ''}</span>
            {st.present ? <EvidenceChips list={st.evidence} pick={pick} setPick={setPick} owner={c.id} /> : <span className="fa-chip dim">missing</span>}
          </li>
        ))}</ol>
      ) : <EvidenceChips list={c.evidence} pick={pick} setPick={setPick} owner={c.id} />}
      {uv && <UnverifiedRefs uv={uv} cx={cx} />}
      {open && <ApiDetail name={pick.name} module={pick.module} onClose={() => setPick(null)} />}
      {open && <MalApiLink refs={c.refs} name={pick.name} />}
    </div>
  );
}

/** Addresses that reference the runtime shell literal, each opening the Disassembly at that address. */
export function UnverifiedRefs({ uv, cx }) {
  const why = uv.reason === 'not-computed' ? 'cross-references were not computed (time budget)' : 'symbols stripped';
  return (
    <div className="fa-unverified">
      <span>{`${why}: cannot tell whether the shell string is used by program code or by the runtime - review the Disassembly references`}</span>
      {uv.reason === 'not-computed' && cx && cx.computeXrefs && (cx.xrefRun === 'running'
        ? <><span className="fa-dim">Computing cross-references...</span><button type="button" className="fa-copy" onClick={(e) => { e.stopPropagation(); cx.cancelXrefs(); }}>Cancel</button></>
        : <button type="button" className="fa-copy" onClick={(e) => { e.stopPropagation(); cx.computeXrefs(); }}>Compute now</button>)}
      {(uv.addresses || []).length > 0 && (
        <span className="fa-unverified-refs">{uv.addresses.map((a) => (
          cx && cx.showAddress
            ? <button key={a} type="button" className="fa-copy mono" onClick={(e) => { e.stopPropagation(); cx.showAddress(a); }} title="Open the Disassembly at this address">{`0x${Number(a).toString(16)}`}</button>
            : <code key={a}>{`0x${Number(a).toString(16)}`}</code>
        ))}</span>
      )}
    </div>
  );
}

function WinCapsView({ wc, r, cx }) {
  const [pick, setPick] = useState(null);
  // same verdicts as the findings bar (rule status and runtime from the severity model)
  const sev = useMemo(() => capabilityFindings(r || { winCaps: wc }), [r, wc]);
  const caps = wc.capabilities || [];
  const seqs = caps.filter((c) => c.kind === 'sequence').sort((a, b) => (a.missing || []).length - (b.missing || []).length || (SIG_RANK[a.signal] ?? 3) - (SIG_RANK[b.signal] ?? 3));
  const groups = caps.filter((c) => c.kind !== 'sequence');
  const byCat = (list) => {
    const m = new Map();
    for (const c of list) { if (!m.has(c.category)) m.set(c.category, []); m.get(c.category).push(c); }
    for (const l of m.values()) l.sort((a, b) => (SIG_RANK[a.signal] ?? 3) - (SIG_RANK[b.signal] ?? 3));
    return [...m.entries()].sort((a, b) => Math.min(...a[1].map((c) => SIG_RANK[c.signal] ?? 3)) - Math.min(...b[1].map((c) => SIG_RANK[c.signal] ?? 3)) || a[0].localeCompare(b[0]));
  };
  const main = groups.filter((c) => c.signal !== 'low');
  const low = groups.filter((c) => c.signal === 'low');
  const sm = wc.summary || {};
  const cards = (list) => <div className="fa-capgrid compact">{list.map((c) => <CapCard key={c.id} c={c} pick={pick} setPick={setPick} st={sev.status[c.id]} rt={sev.runtime} uv={sev.unverified && sev.unverified[c.id]} cx={cx} lv={sev.risk && sev.risk[c.id]} />)}</div>;
  return (
    <>
      <Note>{`Evidence: ${sm.importsExamined ?? 0} imports${sm.delayImportsExamined ? `, ${sm.delayImportsExamined} delay imports` : ''}${sm.ordinalImportsResolved ? `, ${sm.ordinalImportsResolved} ordinals resolved` : ''}, ${sm.stringsExamined ?? 0} strings`}</Note>
      {seqs.length > 0 && <Section title="Sequences" count={seqs.length}>{cards(seqs)}</Section>}
      {byCat(main).map(([cat, list]) => <Section key={cat} title={cat} count={list.length}>{cards(list)}</Section>)}
      {low.length > 0 && (
        <details className="fa-lowsig">
          <summary>{`Low signal (${low.length}): common in benign software`}</summary>
          {byCat(low).map(([cat, list]) => <Section key={cat} title={cat} count={list.length}>{cards(list)}</Section>)}
        </details>
      )}
      {(wc.warnings || []).length > 0 && <Note>{wc.warnings.join(' ')}</Note>}
    </>
  );
}

export function SuspiciousTab({ r, cx }) {
  const phoneW = usePhoneWidth(); // phone layout: Function and Why first, Module after them
  const s = r.suspicious;
  if (!s) return <Pending />;
  if (s.error) return <ErrorBox>{s.error}</ErrorBox>;
  const rows = (s.apis || []).map((a, i) => ({ ...a, i, technique: a.technique ? a.technique.id || a.technique : '' }));
  const csvq = (v) => { const t = String(v ?? ''); return /[",\n]/.test(t) ? `"${t.replace(/"/g, '""')}"` : t; };
  const csv = () => ['module,function,why,signal,evidence,technique', ...rows.map((a) => [a.module, a.name, a.capability, a.signal, a.kind, a.technique].map(csvq).join(','))].join('\n');
  return (
    <DataTable rows={rows} rowKey={(a) => a.i} placeholder="Filter functions" initialSort={{ key: 'signal', dir: 'asc' }}
      toolbar={<CopyBtn small text={csv} label="Copy CSV" title="Copy all rows as CSV" />}
      columns={(phoneW ? (c) => [c[1], c[2], c[0], ...c.slice(3)] : (c) => c)([
        { key: 'module', label: 'Module', width: 'minmax(8rem, 1fr)', mono: true },
        { key: 'name', label: 'Function', width: 'minmax(10rem, 1.3fr)', mono: true },
        { key: 'capability', label: 'Why', width: 'minmax(12rem, 2fr)', render: (a) => <span title={(a.capabilities || []).map((c) => c.capability).join('\n')}>{a.capability}{(a.capabilities || []).length > 1 ? <span className="fa-dim">{` +${a.capabilities.length - 1}`}</span> : null}</span> },
        { key: 'signal', label: 'Signal', width: '6.5rem', render: (a) => <span className={`fa-chip sig-${a.signal}`}>{a.signal}</span>, sort: (a) => SIG_RANK[a.signal] ?? 3 },
        { key: 'kind', label: 'Evidence', width: '7rem' },
        { key: 'technique', label: 'ATT&CK', width: '6rem', mono: true },
        ...(cx && cx.showCallSites ? [{ key: 'sites', label: '', width: '6.5rem', sort: () => '', render: (a) => <button type="button" className="fa-copy" title={`Show the instructions that call ${a.name}`} onClick={(e) => { e.stopPropagation(); cx.showCallSites(a.name); }}>Call sites</button> }] : []),
      ])} />
  );
}

export function CapsTab({ r, cx }) {
  const [pick, setPick] = useState(null);
  if (r.exe && r.exe.kind === 'pe' && r.winCaps) return r.winCaps.error ? <ErrorBox>{r.winCaps.error}</ErrorBox> : <WinCapsView wc={r.winCaps} r={r} cx={cx} />;
  if (!r.caps) return <Pending />;
  if (r.caps.error) return <ErrorBox>{r.caps.error}</ErrorBox>;
  const g = r.caps.groups;
  const isWinExe = !!(r.exe && r.exe.kind === 'pe');
  const realName = new Map();
  if (isWinExe) for (const i of r.exe.model.imports || []) for (const f of i.funcs) if (f.name) realName.set(f.name.toLowerCase(), f.name);
  if (!g.length) return <Note>No API usage matched a capability group{r.detection && r.detection.findings.some((x) => x.kind === 'packer') ? '; the file is packed, so its imports are hidden' : ''}.</Note>;
  return (
    <>
      <div className="fa-dim fa-evidence" title={String(r.caps.source || '').replace(/\s*\(same as [^)]*\)/i, '')}>Evidence sources</div>
      <div className="fa-capgrid">
        {g.map((c) => {
          const t = attackFor(c.tag);
          return (
            <div key={c.tag} className="fa-cap">
              <div className="fa-cap-head">
                <strong>{c.tag}</strong>
                {t && <a href={t.url} target="_blank" rel="noopener noreferrer" className="fa-tag link" title={`MITRE ATT&CK: ${t.name}`}>{t.id}</a>}
              </div>
              <div className="fa-chips">{c.items.map((it, i) => { const nm = realName.get(it.api) || it.name || it.api; return (/^[a-z_][\w]*$/i.test(it.api) && isWinExe
                ? <ApiChip key={i} name={nm} tone={it.via === 'import' ? '' : 'dim'} title={it.via === 'import' ? 'imported' : 'found as a string'} active={pick && pick.tag === c.tag && pick.name === nm} onPick={(p) => setPick(p ? { ...p, tag: c.tag } : null)} />
                : <span key={i} className={`fa-chip ${it.via === 'import' ? '' : 'dim'}`} title={`${it.kind || (it.via === 'import' ? 'imported' : 'found as a string')}${it.module ? ` from ${it.module}` : ''}`}>{nm}</span>); })}</div>
              {pick && pick.tag === c.tag && <ApiDetail name={pick.name} onClose={() => setPick(null)} />}
            </div>
          );
        })}
      </div>
    </>
  );
}

// --- Strings ----------------------------------------------------------------

const STRING_FILTERS = [
  { key: 'all', label: 'All', test: () => true },
  { key: 'url', label: 'URLs', test: (s) => /\b(?:https?|ftp|wss?):\/\//i.test(s) },
  { key: 'ip', label: 'IPs', test: (s) => /\b(?:\d{1,3}\.){3}\d{1,3}\b/.test(s) },
  { key: 'path', label: 'Paths', test: (s) => /[A-Za-z]:\\|\\\\[\w.-]+\\|(?:^|\s)\/(?:usr|etc|tmp|var|home|bin|opt|dev|proc)\//.test(s) },
  { key: 'reg', label: 'Registry', test: (s) => /HKEY_|HKLM|HKCU|\\CurrentVersion\\|^Software\\/i.test(s) },
  { key: 'email', label: 'Emails', test: (s) => /[\w.+-]+@[\w-]+\.[\w.-]+/.test(s) },
  { key: 'file', label: 'File names', test: (s) => /\.(?:exe|dll|sys|bat|cmd|ps1|vbs|js|scr|dat|tmp|log|cfg|ini|pdb|so|dylib)\b/i.test(s) },
];

export function StringsTab({ r, cx }) {
  const [flt, setFlt] = useState('all');
  const [refs, setRefs] = useState(null);
  const phoneW = usePhoneWidth(); // phone layout: the string itself comes first and a tapped row shows it in full
  const findRefs = async (text) => {
    setRefs({ text, busy: true, list: [] });
    try {
      const v = await cx.stringRefs(text);
      const list = (v && v.refs) || [];
      if (list.length === 1 && cx.showAddress) { setRefs(null); cx.showAddress(list[0].address); return; }
      setRefs({ text, list, truncated: v && v.truncated });
    } catch (e) { setRefs({ text, list: [], error: String(e && e.message ? e.message : e) }); }
  };
  const strings = Array.isArray(r.strings) ? r.strings : [];
  const loc = useMemo(() => sectionLocator(r), [r.exe]); // eslint-disable-line react-hooks/exhaustive-deps
  const rows = useMemo(() => strings.map((s) => ({ ...s, section: loc(s.offset) })), [strings, loc]);
  const f = STRING_FILTERS.find((x) => x.key === flt) || STRING_FILTERS[0];
  const shown = useMemo(() => rows.filter((s) => f.test(s.text)), [rows, f]);
  const counts = useMemo(() => Object.fromEntries(STRING_FILTERS.map((x) => [x.key, x.key === 'all' ? rows.length : rows.filter((s) => x.test(s.text)).length])), [rows]);
  if (!r.strings) return <Pending label="Extracting strings" />;
  if (r.strings.error) return <ErrorBox>{r.strings.error}</ErrorBox>;
  const hasSections = sectionsOf(r).length > 0;
  const cols = {
    offset: { key: 'offset', label: 'Offset', width: '7.5rem', mono: true, render: (s) => <Offset value={s.offset} onGo={(o) => cx.goHex(o, s.kind === 'utf16' ? s.text.length * 2 : s.text.length)} /> },
    section: { key: 'section', label: 'Section', width: '7rem', mono: true },
    kind: { key: 'kind', label: 'Enc', width: '4rem', render: (s) => (s.kind === 'utf16' ? 'UTF-16' : 'ASCII'), sort: (s) => s.kind },
    // phone: the string column takes the visible width of the table box
    text: phoneW ? { key: 'text', label: 'String', mono: true, width: `${Math.max(12, Math.floor((phoneW - 56) / 16 * 10) / 10)}rem` } : { key: 'text', label: 'String', mono: true },
    act: { key: 'act', label: '', width: cx.stringRefs ? '13rem' : '7rem', sort: () => '', render: (s) => (
      <span className="fa-row-acts" onClick={(ev) => ev.stopPropagation()}>
        {cx.stringRefs && <button type="button" className="fa-copy" title="Code that references this string (opens the Disassembly)" onClick={() => findRefs(s.text)}>References</button>}
        <SendToMenu getValue={() => s.text} meta={{ name: 'string.txt', type: 'text/plain' }} />
      </span>
    ) },
  };
  return (
    <>
    {refs && <StringRefs refs={refs} cx={cx} onClose={() => setRefs(null)} />}
    <DataTable
      rows={shown}
      placeholder="Search strings"
      maxHeight={600}
      toolbar={(
        <div className="fa-seg">
          {STRING_FILTERS.map((x) => <button key={x.key} type="button" className={flt === x.key ? 'active' : ''} onClick={() => setFlt(x.key)}>{x.label} <span>{counts[x.key]}</span></button>)}
        </div>
      )}
      columns={phoneW ? [cols.text, cols.offset, ...(hasSections ? [cols.section] : []), cols.kind, cols.act] : [cols.offset, ...(hasSections ? [cols.section] : []), cols.kind, cols.text, cols.act]}
      detail={phoneW ? (s) => (
        <div className="fa-strdetail">
          <pre className="fa-pre wrap">{s.text}</pre>
          <div className="fa-row-acts">
            <Offset value={s.offset} onGo={(o) => cx.goHex(o, s.kind === 'utf16' ? s.text.length * 2 : s.text.length)} />
            {hasSections && <span className="mono">{s.section}</span>}
            <span>{s.kind === 'utf16' ? 'UTF-16' : 'ASCII'}</span>
            <CopyBtn small text={s.text} label="Copy" />
            {cols.act.render(s)}
          </div>
        </div>
      ) : null}
    />
    </>
  );
}

/** References to one string: one jumps straight to the Disassembly; several are listed, each opening it. */
function StringRefs({ refs, cx, onClose }) {
  const hex = (a) => `0x${Number(a).toString(16)}`;
  return (
    <div className="fa-strrefs">
      <span className="fa-strrefs-head">{refs.busy ? `Finding references to "${refs.text.slice(0, 60)}"...` : refs.error ? `References: ${refs.error}` : refs.list.length ? `${refs.list.length} reference${refs.list.length === 1 ? '' : 's'} to "${refs.text.slice(0, 60)}"${refs.truncated ? ' (search stopped at its time budget)' : ''}` : `No code references to "${refs.text.slice(0, 60)}"`}</span>
      {(refs.list || []).map((f) => <button key={f.address} type="button" className="fa-copy mono" onClick={() => cx.showAddress && cx.showAddress(f.address)} title="Open the Disassembly at this instruction">{`${hex(f.address)}${f.fn ? ` in ${f.fn}` : ''}`}</button>)}
      <button type="button" className="fa-copy" onClick={onClose}>Close</button>
    </div>
  );
}

// --- Entropy ----------------------------------------------------------------

/**
 * "High entropy" threshold for blocks of n bytes: expected Shannon entropy of uniform random data
 * for that sample size (8 - 255 / (2 n ln 2), the small-sample bias) minus a 0.3 bit margin.
 * 256-byte blocks: 6.98; 4 KB: 7.66; large: 7.7.
 */
export function entropyThreshold(n) {
  const k = Math.max(16, n || 256);
  return Math.round((8 - Math.min(8, 255 / (2 * k * Math.LN2)) - 0.3) * 100) / 100;
}

export function EntropyChart({ blocks, blockSize, bands, total, base = 0, onPick, small }) {
  const thr = entropyThreshold(blockSize);
  const [hover, setHover] = useState(null);
  const W = 1000; const H = small ? 90 : 170;
  if (!blocks || !blocks.length) return null;
  // downsample to at most W points (max per bucket keeps spikes visible)
  const n = blocks.length;
  const pts = Math.min(n, W);
  const per = n / pts;
  const ys = new Float32Array(pts);
  for (let i = 0; i < pts; i++) {
    let mx = 0;
    for (let k = Math.floor(i * per); k < Math.max(Math.floor(i * per) + 1, Math.floor((i + 1) * per)); k++) if (blocks[k] > mx) mx = blocks[k];
    ys[i] = mx;
  }
  const step = W / pts;
  let path = '';
  for (let i = 0; i < pts; i++) path += `${i === 0 ? 'M' : 'L'}${(i * step).toFixed(1)},${(H - (ys[i] / 8) * H).toFixed(1)} `;
  path += `L${W},${H} L0,${H} Z`;
  const hoverBlock = hover === null ? null : Math.min(n - 1, Math.floor(hover * per));
  return (
    <div className="fa-chart-wrap">
      <svg
        className={`fa-chart ${small ? 'small' : ''}`}
        viewBox={`0 0 ${W} ${H}`}
        preserveAspectRatio="none"
        onMouseMove={(e) => { const rc = e.currentTarget.getBoundingClientRect(); setHover(Math.max(0, Math.min(pts - 1, Math.floor(((e.clientX - rc.left) / rc.width) * pts)))); }}
        onMouseLeave={() => setHover(null)}
        onClick={() => { if (onPick && hoverBlock !== null) onPick(base + hoverBlock * blockSize); }}
      >
        {bands.map((b, i) => <rect key={i} x={((b.from - base) / total) * W} y="0" width={Math.max(1, ((b.to - b.from) / total) * W)} height={H} className={`fa-chart-band ${i % 2 ? 'alt' : ''}`} />)}
        <line x1="0" x2={W} y1={H - (thr / 8) * H} y2={H - (thr / 8) * H} className="fa-chart-threshold" />
        <path d={path} className="fa-chart-area" />
        {hover !== null && <line x1={hover * step} x2={hover * step} y1="0" y2={H} className="fa-chart-cursor" />}
      </svg>
      {bands.length > 0 && (
        <div className="fa-chart-bands">
          {bands.map((b, i) => <span key={i} style={{ left: `${((b.from - base) / total) * 100}%`, width: `${((b.to - b.from) / total) * 100}%` }} title={`${b.name}: ${hexOf(b.from)} - ${hexOf(b.to)}`}>{b.name}</span>)}
        </div>
      )}
      <div className="fa-chart-legend">
        <span>{hexOf(base)}</span>
        <span>{hoverBlock !== null ? `${hexOf(base + hoverBlock * blockSize)} - entropy ${blocks[hoverBlock].toFixed(3)}${onPick ? ' - click for hex' : ''}` : `${blockSize}-byte blocks, dashed line ${thr} (random-data level for this block size, minus 0.3)`}</span>
        <span>{hexOf(base + total)}</span>
      </div>
    </div>
  );
}

export function EntropyTab({ r, cx }) {
  const e = r.entropy;
  if (!e) return <Pending />;
  if (e.error) return <ErrorBox>{e.error}</ErrorBox>;
  const thr = entropyThreshold(e.blockSize);
  const high = Array.from(e.blocks).filter((v) => v >= thr).length;
  return (
    <>
      <KV compact rows={[['Overall', `${e.overall.toFixed(3)} bits per byte`], ['Blocks', `${e.blocks.length} x ${e.blockSize} bytes`], [`Blocks at or above ${thr}`, `${high} (${e.blocks.length ? Math.round((high / e.blocks.length) * 100) : 0}%)`]]} />
      <EntropyChart blocks={e.blocks} blockSize={e.blockSize} bands={sectionsOf(r)} total={cx.bytes.length} onPick={(o) => cx.goHex(o, e.blockSize)} />
    </>
  );
}

// --- Embedded ---------------------------------------------------------------

function useSha256(bytes) {
  const [h, setH] = useState('');
  useEffect(() => {
    let live = true;
    setH('');
    if (!bytes || !bytes.length || !(globalThis.crypto && crypto.subtle)) return undefined;
    crypto.subtle.digest('SHA-256', bytes).then((d) => { if (live) setH(Array.from(new Uint8Array(d), (x) => x.toString(16).padStart(2, '0')).join('')); }).catch(() => {});
    return () => { live = false; };
  }, [bytes]);
  return h;
}

function EmbeddedRow({ it, cx }) {
  const slice = useMemo(() => cx.bytes.subarray(it.offset, it.offset + it.length), [cx.bytes, it.offset, it.length]);
  const sha = useSha256(slice);
  const name = `${cx.node.name.replace(/\.[^.]+$/, '')}_${it.offset.toString(16)}.${it.ext || 'bin'}`;
  const isImg = /PNG|JPEG|GIF|BMP/.test(it.type);
  const [url, setUrl] = useState(null);
  useEffect(() => {
    if (!isImg) return undefined;
    const u = URL.createObjectURL(new Blob([slice], { type: { PNG: 'image/png', JPEG: 'image/jpeg', GIF: 'image/gif', BMP: 'image/bmp' }[it.type] }));
    setUrl(u);
    return () => URL.revokeObjectURL(u);
  }, [isImg, slice, it.type]);
  return (
    <div className="fa-emb">
      <div className="fa-emb-main">
        <div className="fa-emb-title"><strong>{it.label || it.type}</strong>{it.truncated && <Chip tone="warn">truncated</Chip>}<span className="fa-dim">{it.info}</span></div>
        <KV compact rows={[
          ['Offset', <span key="o"><Offset value={it.offset} onGo={(o) => cx.goHex(o, it.length)} />{` (${it.offset})`}</span>],
          ['Length', `${it.length} bytes${it.truncated ? ` of ${it.declaredLength} declared` : ''}`],
          ['Confirmed by', it.how], ['SHA-256', sha ? <span className="fa-hashv"><code>{sha}</code><CopyBtn small text={sha} label="" /></span> : '...'],
        ]} />
        <div className="fa-row-actions">
          <button type="button" className="fa-btn small primary" onClick={() => cx.openChild(slice.slice(), name, { kind: 'carved', offset: it.offset })}><FolderOpen size={13} /> Analyze</button>
          <button type="button" className="fa-btn small" onClick={() => download(name, slice)}><Download size={13} /> Save</button>
          <SendToMenu getValue={() => slice.slice()} meta={{ name, type: 'application/octet-stream' }} />
        </div>
      </div>
      {url && <img className="fa-emb-preview" src={url} alt={`${it.type} at ${hexOf(it.offset)}`} />}
    </div>
  );
}

export function EmbeddedTab({ r, cx }) {
  const cv = r.carve;
  if (!cv) return <Pending label="Scanning for embedded content" />;
  if (cv.error) return <ErrorBox>{cv.error}</ErrorBox>;
  if (cv.skipped) return (
    <div className="fa-slow">
      <div className="fa-slow-head"><strong>Not carved</strong><span className="fa-dim">{`${cv.reason || 'This format'} normally contains other files.`}</span></div>
      <div className="fa-row-actions"><button type="button" className="fa-btn small" onClick={() => cx.carveNow && cx.carveNow()}>Carve embedded files</button></div>
    </div>
  );
  const items = [...cv.items];
  const trailing = (r.image && r.image.trailing) || cv.trailing;
  const peOverlay = r.exe && r.exe.kind === 'pe' && r.exe.model.overlaySize > 0 ? { offset: r.exe.model.overlayOffset, length: r.exe.model.overlaySize } : null;
  const known = trailing && regionKind(r, trailing.offset); // certificate / COFF symbol table: not appended data
  const tail = peOverlay || (known ? null : trailing);
  const tailCovered = tail && items.some((x) => x.offset === tail.offset && x.length === tail.length);
  return (
    <>
      {tail && !tailCovered && (
        <EmbeddedRow cx={cx} it={{ type: 'Appended data', label: peOverlay ? 'Overlay (data after the last section)' : `Data after the end of the ${(cv.self && cv.self.type) || (r.image && r.image.format) || 'file'}`, ext: 'bin', offset: tail.offset, length: tail.length, info: `${formatSize(tail.length)}`, how: peOverlay ? 'end of the last section in the PE section table' : 'end of the format structure' }} />
      )}
      {items.map((it) => <EmbeddedRow key={it.offset} it={it} cx={cx} />)}
      {!items.length && !tail && <Note>No embedded files or appended data.</Note>}
    </>
  );
}

// --- Archive contents -------------------------------------------------------

export function ContentsTab({ r, cx }) {
  const ar = r.archive;
  const [pw, setPw] = useState('');
  if (!ar) return <Pending label="Reading the archive" />;
  if (ar.error) return <ErrorBox>{ar.error}</ErrorBox>;
  const info = r.entryInfo || {};
  const anyEnc = ar.entries.some((e) => e.encrypted);
  const rows = ar.entries.map((e) => ({ ...e, info: info[e.index] }));
  const open = (e) => { if (!e.isDir) cx.openEntry(e, pw); };
  const listing = () => JSON.stringify(rows.map(({ info: i, ...e }) => ({ ...e, detected: i && i.type, sha256: i && i.sha256, md5: i && i.md5 })), null, 2);
  return (
    <>
      <KV compact rows={[
        ['Format', ar.label], ['Entries', (() => { const d = ar.entries.filter((e) => e.isDir).length, f = ar.entries.length - d; return `${f} file${f === 1 ? '' : 's'}${d ? `, ${d} director${d === 1 ? 'y' : 'ies'}` : ''}`; })()],
        ['Total size', `${formatSize(ar.entries.reduce((a, e) => a + (e.size || 0), 0))} unpacked`],
        ['Header', ar.kind === '7z' ? `${ar.headerEncoding || ''}${ar.headerEncrypted ? ' (encrypted)' : ''}` : ''],
        ['Limits', ar.unsupported || ''],
        ['Comment', ar.comment], ['Wrapper', ar.wrapper ? `${ar.wrapper.label}${ar.wrapper.header && ar.wrapper.header.name ? `, original name ${ar.wrapper.header.name}` : ''}` : ''],
      ]} />
      {cx.pendingEntry && cx.pendingEntry.confirm && (
        <div className="fa-confirm">
          <strong>{cx.pendingEntry.entry.path} expands to {formatSize(cx.pendingEntry.entry.size)}{cx.pendingEntry.entry.csize ? ` from ${formatSize(cx.pendingEntry.entry.csize)}` : ''}.</strong>
          <span>Possible decompression bomb. Extraction stops past the declared size.</span>
          <div className="fa-row-actions">
            <button type="button" className="fa-btn small primary" onClick={() => cx.openEntry(cx.pendingEntry.entry, pw, true)}>Expand anyway</button>
            <button type="button" className="fa-btn small" onClick={() => cx.cancelEntry()}>Cancel</button>
          </div>
        </div>
      )}
      {cx.entryError && <ErrorBox>{cx.entryError}</ErrorBox>}
      <DataTable
        rows={rows}
        placeholder="Filter entries"
        maxHeight={620}
        rowKey={(e) => e.index}
        onRowClick={open}
        rowClass={(e) => `${e.isDir ? 'dir' : ''} ${e.info && e.info.mismatch ? 'flag' : ''} ${e.pathWarnings && e.pathWarnings.length ? 'flag' : ''}`}
        toolbar={(
          <>
            {anyEnc && (
              <label className="fa-pw"><Lock size={12} />
                <input type="password" className="fa-input narrow" placeholder="Archive password" value={pw} onChange={(e) => setPw(e.target.value)} aria-label="Archive password" />
              </label>
            )}
            {cx.identifying && <span className="fa-count"><span className="fa-spin small" /> identifying entries</span>}
            <button type="button" className="fa-copy" onClick={() => download(`${cx.node.name}.listing.json`, listing(), 'application/json')}><Download size={11} /> Listing JSON</button>
          </>
        )}
        columns={[
          { key: 'path', label: 'Name', width: 'minmax(10rem, 3fr)', mono: true, render: (e) => <span className="fa-entry-name">{e.encrypted && <Lock size={11} />}<span className="fa-ellip fa-ellip-l" title={safeText(e.note ? `${e.path} ${e.note}` : e.path)}><bdi>{safeText(e.path)}{e.note ? <span className="fa-dim"> {e.note}</span> : null}</bdi></span>{e.pathWarnings && e.pathWarnings.length ? <Chip tone="danger">{e.pathWarnings.join(', ')}</Chip> : null}</span> },
          { key: 'size', label: 'Size', width: '5.5rem', align: 'right', render: (e) => (e.isDir ? '' : e.size == null ? '?' : formatSize(e.size)), sort: (e) => e.size || 0 },
          { key: 'csize', label: 'Packed', width: '5.5rem', align: 'right', hideBelow: 1000, render: (e) => (e.isDir ? '' : formatSize(e.csize)), sort: (e) => e.csize || 0 },
          { key: 'methodName', label: 'Method', width: '5.5rem', hideBelow: 1000 },
          { key: 'mtime', label: 'Modified', width: '11rem', mono: true, hideBelow: 1100 },
          { key: 'encryption', label: 'Encrypted', width: '6.8rem', hideBelow: anyEnc ? 0 : 1100, render: (e) => (e.encrypted ? <Chip tone="warn">{e.encryption}</Chip> : '') },
          { key: 'type', label: 'Detected type', width: 'minmax(9.5rem, 2fr)', render: (e) => (e.isDir ? '' : e.info ? (e.info.error ? <span className="fa-dim">{e.info.code === 'PASSWORD' ? 'needs password' : e.info.code === 'TOO_BIG' ? (cx && cx.identifyEntry ? <button type="button" className="fa-copy" onClick={(ev) => { ev.stopPropagation(); cx.identifyEntry(e.index); }} title="Identify this large entry (it is decompressed in the background)">large: Identify</button> : 'large: open to identify') : e.info.error}</span> : <span className={e.info.mismatch ? 'fa-danger' : ''}>{e.info.type}</span>) : <span className="fa-dim">{e.encrypted ? 'encrypted: open with the password' : ['1', '2', '3', '4', '6'].includes(e.typeflag) ? e.methodName : !e.supported ? 'unsupported method' : e.size > 64 * 1048576 ? (cx && cx.identifyEntry ? <button type="button" className="fa-copy" onClick={(ev) => { ev.stopPropagation(); cx.identifyEntry(e.index); }} title="Not identified automatically (over 64 MB); identify it now">over 64 MB: Identify</button> : 'over 64 MB: open to identify') : e.error ? 'unreadable' : '...'}</span>), sort: (e) => (e.info && e.info.type) || '' },
          { key: 'status', label: 'Status', width: '7rem', render: (e) => { const w = e.info && e.info.warnings ? e.info.warnings : []; const crc = w.some((x) => /CRC/i.test(x)); return e.error ? <span className="fa-danger" title={e.error}>error</span> : crc ? <span className="fa-danger" title={w.join(' ')}>CRC mismatch</span> : e.info && !e.info.error ? 'ok' : ''; }, sort: (e) => (e.error ? 2 : e.info && (e.info.warnings || []).length ? 1 : 0) },
          { key: 'sha', label: 'SHA-256', width: '9.5rem', mono: true, render: (e) => (e.info && e.info.sha256 ? <span className="fa-ioc" title={e.info.sha256}>{e.info.sha256.slice(0, 12)}<CopyBtn small text={e.info.sha256} label="" title="Copy the full SHA-256" /></span> : ''), sort: (e) => (e.info && e.info.sha256) || '' },
          { key: 'act', label: '', width: '8.5rem', render: (e) => (e.isDir ? '' : <span className="fa-row-acts" onClick={(ev) => ev.stopPropagation()}><button type="button" className="fa-copy" title="Save this entry" onClick={(ev) => { ev.stopPropagation(); cx.downloadEntry(e, pw); }}><Download size={11} /></button><SendToMenu getValue={() => cx.entryBytes(e, pw)} meta={{ name: e.name || 'entry.bin', type: 'application/octet-stream' }} /></span>), sort: () => '' },
        ]}
      />
    </>
  );
}

// --- Image ------------------------------------------------------------------

export function ImageTab({ r, cx }) {
  const img = r.image;
  const [url, setUrl] = useState(null);
  useEffect(() => {
    const u = URL.createObjectURL(new Blob([cx.bytes], { type: r.ident.mime || 'application/octet-stream' }));
    setUrl(u);
    return () => URL.revokeObjectURL(u);
  }, [cx.bytes, r.ident.mime]);
  const [exif, setExif] = useState(null);
  useEffect(() => {
    let live = true;
    setExif(null);
    import('../../lib/forensics/forensicsOps.js').then((m) => m.exifRows(cx.bytes)).then((x) => { if (live) setExif(x); }).catch((e) => { if (live) setExif({ rows: [], note: String(e && e.message ? e.message : e) }); });
    return () => { live = false; };
  }, [cx.bytes]);
  const ihdr = img && img.items && img.items[0] && img.items[0].type === 'IHDR' ? img.items[0].note : '';
  return (
    <>
      <div className="fa-image-top">
        <div className="fa-image-preview">{url && <img src={url} alt={cx.node.name} />}</div>
        <div className="fa-image-meta">
          <KV rows={[
            ['Format', img && img.format], ['Dimensions', img && img.dims ? `${img.dims.width} x ${img.dims.height}` : ''],
            ['Pixel format', ihdr ? ihdr.replace(/^\d+ x \d+,\s*/, '') : ''],
            ['Structure', img && img.items ? `${img.items.length} ${img.format === 'JPEG' ? 'segments' : 'chunks'}${img.badCrc ? `, ${img.badCrc} bad CRC` : ''}` : ''],
            ['End marker', img ? (img.endFound ? <span><Offset value={img.endOffset} onGo={cx.goHex} /> </span> : 'not found') : ''],
            ['After the end', img && img.trailing ? <span className="fa-danger">{formatSize(img.trailing.length)} at <Offset value={img.trailing.offset} onGo={(o) => cx.goHex(o, img.trailing.length)} /></span> : (img ? 'nothing' : '')],
          ]} />
          <Note>Pixel analysis: Steganography &gt; Analyze</Note>
        </div>
      </div>
      {!img ? <Pending /> : img.error ? <ErrorBox>{img.error}</ErrorBox> : (
        <Section title="Structure" count={img.items.length}>
          <DataTable rows={img.items} filterable={img.items.length > 12} rowClass={(x) => (x.crcOk === false || x.status === 'bad' ? 'flag' : '')} columns={[
            { key: 'offset', label: 'Offset', width: '7rem', mono: true, render: (x) => <Offset value={x.offset} onGo={(o) => cx.goHex(o, x.length + 12)} /> },
            { key: 'type', label: 'Type', width: '7rem', mono: true },
            { key: 'length', label: 'Length', width: '7rem', align: 'right' },
            { key: 'crc', label: 'CRC', width: '7rem', render: (x) => (x.crcOk === undefined ? '' : x.crcOk ? 'ok' : <span className="fa-danger">bad</span>), sort: (x) => String(x.crcOk) },
            { key: 'note', label: 'Detail', render: (x) => x.note || '' },
          ]} />
        </Section>
      )}
      {img && img.texts && img.texts.length > 0 && (
        <Section title="Text chunks" count={img.texts.length}>
          <DataTable rows={img.texts} columns={[{ key: 'kind', label: 'Kind', width: '6rem' }, { key: 'key', label: 'Key', width: '10rem', mono: true }, { key: 'value', label: 'Value', mono: true }]} />
        </Section>
      )}
      <Section title="Metadata" count={exif && exif.rows ? exif.rows.length : undefined}>
        {!exif ? <Pending /> : exif.rows && exif.rows.length ? (
          <DataTable rows={exif.rows.map(([k, v]) => ({ k, v: String(v) }))} columns={[{ key: 'k', label: 'Tag', width: '16rem', mono: true }, { key: 'v', label: 'Value', mono: true }]} />
        ) : <Note>No EXIF, XMP or IPTC metadata.</Note>}
        {exif && exif.gps && <Note>GPS: {exif.gps.latitude}, {exif.gps.longitude}</Note>}
      </Section>
    </>
  );
}

// --- Script / text content --------------------------------------------------

export function ContentTab({ r, cx }) {
  const s = r.script;
  const [wrap, setWrap] = useState(true);
  const [enc, setEnc] = useState(null); // { id, text } when the user picks another code page
  const pickEncoding = async (id) => {
    if (!id || (s.encoding && id === s.encoding.used)) { setEnc(null); return; }
    const m = await import('../../lib/utilpack/codepages.js');
    try { setEnc({ id, text: m.decodeBytes(cx.bytes, id) }); } catch (e) { setEnc({ id, text: `Could not decode as ${id}: ${e.message}` }); }
  };
  if (!s) return <Pending />;
  if (s.error) return <ErrorBox>{s.error}</ErrorBox>;
  const m = s.metrics;
  return (
    <>
      <KV compact rows={[
        ['Language', s.language], ['Size', `${m.characters} characters, ${m.lines} lines`],
        ['Longest line', `${m.longestLine} characters (line ${m.longestLineNumber})`], ['Average line', `${m.averageLine} characters`],
        ['Punctuation ratio', `${Math.round(m.symbolRatio * 100)}%`],
        ['Encoding', s.encoding && s.encoding.candidates && s.encoding.candidates.length ? (
          <select key="enc" className="fa-input narrow" value={enc ? enc.id : s.encoding.used} onChange={(e) => pickEncoding(e.target.value)} aria-label="Text encoding" title="Not UTF-8: detected code page; pick another to re-decode">
            {s.encoding.candidates.map((id) => <option key={id} value={id}>{id}{id === s.encoding.used ? ' (detected)' : ''}</option>)}
          </select>
        ) : (s.encoding ? s.encoding.used : '')],
      ]} />
      {s.indicators.length > 0 && (
        <Section title="Obfuscation and behavior indicators" count={s.indicators.length}>
          <DataTable rows={s.indicators} filterable={false} columns={[
            { key: 'severity', label: 'Risk', width: '5.5rem', render: (x) => <span className={`fa-sev ${x.severity}`}>{sevLabel(x.severity)}</span>, sort: (x) => ({ high: 0, medium: 1, low: 2 }[x.severity]) },
            { key: 'name', label: 'Indicator', width: '14rem' },
            { key: 'count', label: 'Count', width: '5rem', align: 'right' },
            { key: 'hint', label: 'Meaning' },
            { key: 'matches', label: 'Matches', width: 'minmax(12rem, 2fr)', render: (x) => (x.matches.length ? <details><summary>{x.matches.length} match{x.matches.length > 1 ? 'es' : ''}</summary><div className="fa-matches">{x.matches.map((mm, i) => <code key={i}>{mm.text}</code>)}</div></details> : ''), sort: (x) => x.matches.length },
          ]} />
        </Section>
      )}
      {s.blobs.length > 0 && (
        <Section title="Encoded blobs" count={s.blobs.length}>
          <DataTable rows={s.blobs.map((b, i) => ({ ...b, i }))} filterable={false} columns={[
            { key: 'kind', label: 'Encoding', width: '6rem' },
            { key: 'offset', label: 'Position', width: '6.5rem', align: 'right', title: 'character position in the text' },
            { key: 'length', label: 'Chars', width: '5.5rem', align: 'right' },
            { key: 'type', label: 'Decodes to', width: '12rem', render: (b) => b.decoded.type, sort: (b) => b.decoded.type },
            { key: 'text', label: 'Decoded', render: (b) => (b.decoded.text ? <details><summary className="mono">{b.decoded.text.slice(0, 120)}{b.decoded.text.length > 120 ? ` (${b.decoded.text.length} chars)` : ''}</summary><pre className="fa-pre wrap">{b.decoded.text}</pre></details> : `${b.decoded.length} bytes`), sort: (b) => b.decoded.length },
            { key: 'act', label: '', width: '6.5rem', render: (b) => <button type="button" className="fa-copy" onClick={(e) => { e.stopPropagation(); cx.openChild(b.bytes, `${cx.node.name}.${b.kind.toLowerCase()}${b.i}.bin`, { kind: 'decoded' }); }}><FolderOpen size={11} /> Analyze</button>, sort: () => '' },
          ]} />
        </Section>
      )}
      <Section title="Content" actions={<><button type="button" className={`fa-copy ${wrap ? 'on' : ''}`} onClick={() => setWrap(!wrap)}>{wrap ? 'Wrap on' : 'Wrap off'}</button><CopyBtn small text={s.text} label="Copy" /></>}>
        <TextBlock text={enc ? enc.text : s.text} wrap={wrap} lineNumbers maxHeight={640} />
      {((s.layers || []).length > 0 || (s.deobNotes || []).length > 0) && (
        <Section title="Decoded layers" count={(s.layers || []).length}>
          {(s.deobNotes || []).map((n) => <div key={n} className="fa-layer-note">{n}</div>)}
          {(s.layers || []).map((L, k) => (
            <div key={k} className="fa-layer">
              <div className="fa-layer-head"><span className="fa-chip">{`${k + 1}${k === s.layers.length - 1 ? ' (final)' : ''}`}</span><span className="fa-dim">{L.kind}</span><CopyBtn small text={L.text} label="Copy" /></div>
              <TextBlock text={L.text} wrap lineNumbers={L.text.split('\n').length > 3} maxHeight={320} />
            </div>
          ))}
        </Section>
      )}
      </Section>
    </>
  );
}

// --- YARA / Raw -------------------------------------------------------------

export function YaraTab({ reports, loadReports, cx }) {
  useEffect(() => { loadReports(); }, [loadReports]);
  if (!reports) return <Pending label="Generating" />;
  const y = reports.find((x) => x.title === 'YARA rule draft');
  if (!y) return <Note>No rule draft for this file.</Note>;
  return (
    <>
      <div className="fa-toolbar">
        <CopyBtn text={y.text} label="Copy rule" />
        <button type="button" className="fa-btn" onClick={() => download(`${cx.node.name.replace(/\.[^.]+$/, '')}.yar`, y.text)}><Download size={13} /> Save .yar</button>
        <span className="fa-chip warn" title="Remove generic strings and test on clean files before use">draft</span>
      </div>
      {(() => { const sc = (y.text.match(/^\/\/\s*Self-check:\s*(.+)$/m) || [])[1]; if (!sc) return null; const bad = /false|not|fail|0\//i.test(sc) && !/condition is true/i.test(sc); return <div className={`fa-selfcheck ${bad ? 'bad' : 'ok'}`} title={sc}><strong>Self-check</strong> {sc.split(/;\s*/)[0]}</div>; })()}
      <TextBlock text={y.text} wrap={false} />
    </>
  );
}

// Text reports re-encode the whole file for the catalogue operations: above this size they run only on request.
const RAW_AUTO_LIMIT = 32 * 1024 * 1024;

/** PDB / build path report: project paths open, the grouped runtime / library paths collapsed with counts. */
function PdbReport({ text }) {
  const blocks = String(text).split(/\n(?=Full list - )/);
  const head = blocks[0].replace(/\nGrouped \(collapsed here[\s\S]*$/, '');
  const groups = blocks.slice(1).map((b) => { const lines = b.split('\n'); const m = /^Full list - (.+?) \((\d+)\)/.exec(lines[0]) || []; return { name: m[1] || lines[0], count: Number(m[2]) || lines.length - 1, body: lines.slice(1).filter((l) => l.trim()).map((l) => l.trim()).join('\n') }; });
  return (
    <>
      <TextBlock text={head.trim()} wrap={false} maxHeight={360} />
      {groups.map((g) => (
        <details key={g.name} className="fa-pdbgroup">
          <summary>{`${g.name} (${g.count})`}</summary>
          <TextBlock text={g.body} wrap={false} maxHeight={420} />
        </details>
      ))}
    </>
  );
}

export function RawTab({ r, reports, loadReports, cx, structured }) {
  const big = cx.bytes.length > RAW_AUTO_LIMIT;
  const [go, setGo] = useState(!big);
  useEffect(() => { if (go) loadReports(); }, [loadReports, go]);
  const [closed, setClosed] = useState({});
  const json = () => JSON.stringify(structured(), (k, v) => (typeof v === 'bigint' ? `0x${v.toString(16)}` : v && typeof v === 'object' && ArrayBuffer.isView(v) ? (v instanceof Float32Array ? Array.from(v, (x) => Math.round(x * 1000) / 1000) : `(${v.length} bytes)`) : v), 2);
  return (
    <>
      <div className="fa-toolbar">
        <CopyBtn text={json} label="Copy JSON" />
        <button type="button" className="fa-btn" onClick={() => download(`${cx.node.name}.analysis.json`, json(), 'application/json')}><Download size={13} /> Save JSON</button>
      </div>
      {!go && !reports && (
        <div className="fa-slow">
          <div className="fa-slow-head"><strong>{`Large file (${formatSize(cx.bytes.length)}): the text reports are slow and memory-heavy`}</strong><span className="fa-dim">The structured JSON above is complete.</span></div>
          <div className="fa-row-actions"><button type="button" className="fa-btn small primary" onClick={() => setGo(true)}>Continue</button></div>
        </div>
      )}
      {go && !reports ? <Pending label="Running operations" /> : !reports ? null : reports.map((x, i) => (
        <section key={i} className="fa-raw">
          <header>
            <button type="button" className="fa-raw-toggle" onClick={() => setClosed((c) => ({ ...c, [i]: !c[i] }))} aria-expanded={!closed[i]}>{closed[i] ? '+' : '-'} {x.title}</button>
            <span className="fa-count">{x.text.split('\n').length} lines</span>
            <CopyBtn small text={x.text} label="" />
          </header>
          {!closed[i] && (x.title === 'PDB / build path' ? <PdbReport text={x.text} /> : <TextBlock text={x.text} wrap={false} maxHeight={520} />)}
        </section>
      ))}
      {reports && !reports.length && <Note>No operation reports for this file type.</Note>}
    </>
  );
}

export { GenericValue, ExternalLink };
