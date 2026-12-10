// Renderers for the analyzer registry (lib/analyzerSpecs.js). Any analyzer
// without a dedicated renderer gets the generic one, so a newly landed module
// shows up automatically.
import React, { useEffect, useState } from 'react';
import { FolderOpen, Download } from 'lucide-react';
import { KV, Section, Note, DataTable, Offset, GenericValue, Chip, formatSize, CopyBtn, TextBlock, download, sevLabel } from './ui.jsx';
import { ApiChip, ApiDetail } from './WinApi.jsx';
import { useActiveInterval } from '../shared/index.js';

const sevCell = (x) => { const s = String(x.severity || 'info').toLowerCase(); return <span className={`fa-sev ${s === 'critical' ? 'high' : s}`}>{sevLabel(s)}</span>; };

function FindingsTable({ findings }) {
  if (!findings || !findings.length) return null;
  return (
    <Section title="Findings" count={findings.length}>
      <DataTable rows={findings} filterable={false} columns={[
        { key: 'severity', label: 'Risk', width: '5.5rem', render: sevCell, sort: (x) => ({ critical: -1, high: 0, medium: 1, low: 2, info: 3 }[String(x.severity).toLowerCase()] ?? 4) },
        { key: 'title', label: 'Finding', width: 'minmax(12rem, 1.5fr)', render: (x) => <span title={String(x.detail || '')}>{x.title || x.message}</span>, sort: (x) => x.title || x.message },
        // informational rows explain rather than report: their detail stays in the tooltip
        { key: 'detail', label: 'Detail', render: (x) => { if (String(x.severity).toLowerCase() === 'info') return null; const d = String(x.detail || (Array.isArray(x.evidence) ? x.evidence.join(', ') : x.evidence) || ''); const s1 = d.split(/(?<=\.)\s+(?=[A-Z])/)[0]; const first = s1.length > 110 ? `${s1.slice(0, 108)}...` : s1; return <span className="fa-ellip" title={d}>{first}</span>; }, sort: (x) => String(x.detail || '') },
      ]} />
    </Section>
  );
}

function rest(obj, omit) {
  const o = {};
  for (const k of Object.keys(obj || {})) if (!omit.includes(k)) o[k] = obj[k];
  return o;
}

const IOC_LABEL = { url: 'URL', ipv4: 'IPv4', ipv6: 'IPv6', domain: 'Domain', email: 'Email', registry: 'Registry key', windows_path: 'Windows path', unix_path: 'Unix path', base64_blob: 'Base64 blob' };

function Iocs({ res, cx }) {
  const rows = (res.indicators || []).map((x) => ({ ...x, first: x.occurrences && x.occurrences[0] ? x.occurrences[0].offset : null }));
  if (!rows.length) return <Note>No indicators in the strings of this file.</Note>;
  const counts = Object.entries(res.counts || {});
  return (
    <>
      {res.cellScan && res.cellScan.stopped && (
        <div className="fa-warnline">{`Database cells scanned: ${res.cellScan.cells.toLocaleString('en-US')} of ${(res.cellScan.total || res.cellScan.cells).toLocaleString('en-US')} text cells (time budget reached)`}
          {cx && cx.scanAllCells && <button type="button" className="fa-copy" onClick={() => cx.scanAllCells()}>Scan all</button>}
        </div>
      )}
      <div className="fa-chips flat">{counts.map(([k, n]) => <Chip key={k}>{`${IOC_LABEL[k] || k.replace(/_/g, ' ')} ${n}`}</Chip>)}</div>
      <DataTable rows={rows} placeholder="Filter indicators" maxHeight={620} columns={[
        { key: 'category', label: 'Type', width: '9rem', render: (x) => IOC_LABEL[x.category] || x.category.replace(/_/g, ' ') },
        { key: 'value', label: 'Value', width: 'minmax(16rem, 3fr)', mono: true, render: (x) => <span className="fa-ioc">{x.value}<CopyBtn small text={x.value} label="" /></span> },
        { key: 'confidence', label: 'Confidence', width: '6.5rem' },
        { key: 'tags', label: 'Tags', width: 'minmax(8rem, 1.5fr)', render: (x) => (x.tags || []).join(', '), sort: (x) => (x.tags || []).join(',') },
        { key: 'first', label: 'Offsets', width: '10rem', render: (x) => <span className="fa-offs">{(x.occurrences || []).map((o, i) => <Offset key={i} value={o.offset} onGo={(off) => cx.goHex(off, x.value.length)} />)}</span>, sort: (x) => x.first ?? 0 },
      ]} />
    </>
  );
}

function Xor({ res, cx }) {
  const hits = res.hits || [];
  if (!hits.length) return <Note>No XOR, ROL or ADD encoded executables or strings found.</Note>;
  return (
    <DataTable rows={hits} maxHeight={560} columns={[
      { key: 'offset', label: 'Offset', width: '7rem', mono: true, render: (h) => <Offset value={h.offset} onGo={(o) => cx.goHex(o, h.length || 64)} /> },
      { key: 'method', label: 'Method', width: '6rem' },
      { key: 'keyDisplay', label: 'Key', width: '8rem', mono: true },
      { key: 'kind', label: 'Found', width: '9rem' },
      { key: 'detail', label: 'Detail' },
      { key: 'preview', label: 'Decoded preview', mono: true, width: 'minmax(10rem, 1.5fr)' },
      { key: 'act', label: '', width: '6.5rem', sort: () => '', render: (h) => (cx.decodePayload ? <button type="button" className="fa-copy" onClick={(e) => { e.stopPropagation(); cx.decodePayload(h); }}><FolderOpen size={11} /> Analyze</button> : null) },
    ]} />
  );
}

function Crypto({ res, cx }) {
  const hits = res.hits || [];
  const imm = res.immediates || [];
  const alpha = res.customAlphabets || [];
  if (!hits.length && !imm.length && !alpha.length) return <Note>No cryptographic constants found.</Note>;
  return (
    <>
      {hits.length > 0 && (
        <Section title="Constant tables" count={hits.length}>
          <DataTable rows={hits} columns={[
            { key: 'name', label: 'Constant', width: 'minmax(12rem, 2fr)' }, { key: 'family', label: 'Algorithm', width: '8rem' },
            { key: 'offset', label: 'Offset', width: '7rem', mono: true, render: (h) => <Offset value={h.offset} onGo={(o) => cx.goHex(o, h.length)} /> },
            { key: 'section', label: 'Section', width: '6rem', mono: true }, { key: 'confidence', label: 'Confidence', width: '6.5rem' },
            { key: 'matched', label: 'Matched', width: '7rem', render: (h) => `${h.matchedEntries}/${h.totalEntries}`, sort: (h) => h.matchedEntries / (h.totalEntries || 1) },
          ]} />
        </Section>
      )}
      {imm.length > 0 && (
        <Section title="Immediate values in code" count={imm.length}>
          <DataTable rows={imm} columns={[
            { key: 'name', label: 'Constant' }, { key: 'family', label: 'Algorithm', width: '8rem' }, { key: 'value', label: 'Value', mono: true, width: '9rem' },
            { key: 'offsets', label: 'Offsets', render: (h) => <span className="fa-offs">{h.offsets.map((o, i) => <Offset key={i} value={o} onGo={cx.goHex} />)}</span>, sort: (h) => h.offsets.length },
          ]} />
        </Section>
      )}
      {alpha.length > 0 && (
        <Section title="Custom alphabets" count={alpha.length}>
          <DataTable rows={alpha} columns={[{ key: 'offset', label: 'Offset', width: '7rem', render: (h) => <Offset value={h.offset} onGo={(o) => cx.goHex(o, 64)} /> }, { key: 'symbolSet', label: 'Kind', width: '8rem' }, { key: 'alphabet', label: 'Alphabet', mono: true }]} />
        </Section>
      )}
    </>
  );
}

function PeDeep({ res, cx }) {
  const vi = res.versionInfo;
  const leaves = (res.resources && res.resources.leaves) || [];
  return (
    <>
      <FindingsTable findings={res.anomalies} />
      {vi && vi.strings && (
        <Section title="Version information">
          <KV rows={[...Object.entries(vi.strings).map(([k, v]) => [k, v]), ['Fixed file version', vi.fixed && vi.fixed.fileVersion], ['File type', vi.fixed && vi.fixed.fileTypeName], ['Language', vi.resourceLang]]} />
        </Section>
      )}
      {leaves.length > 0 && (
        <Section title="Resources" count={leaves.length}>
          <DataTable rows={leaves} columns={[
            { key: 'typeName', label: 'Type', width: '8rem', render: (l) => l.typeName || l.typeId },
            { key: 'label', label: 'Name', width: '6rem', mono: true },
            { key: 'language', label: 'Language', width: '11rem' },
            { key: 'offset', label: 'Offset', width: '7rem', mono: true, render: (l) => (l.offset >= 0 ? <Offset value={l.offset} onGo={(o) => cx.goHex(o, l.size)} /> : '-') },
            { key: 'size', label: 'Size', width: '6.5rem', align: 'right' },
            { key: 'entropy', label: 'Entropy', width: '5.5rem', align: 'right', render: (l) => (typeof l.entropy === 'number' ? l.entropy.toFixed(2) : '') },
            { key: 'sniff', label: 'Content', render: (l) => (l.sniff ? l.sniff.label : ''), sort: (l) => (l.sniff ? l.sniff.label : '') },
            { key: 'act', label: '', width: '6.5rem', sort: () => '', render: (l) => (l.offset >= 0 && l.available > 0 ? <button type="button" className="fa-copy" onClick={(e) => { e.stopPropagation(); cx.openChild(cx.bytes.slice(l.offset, l.offset + l.available), `${cx.node.name}.rsrc_${l.typeName || l.typeId}_${l.label}.bin`.replace(/[#\s]/g, ''), { kind: 'resource', offset: l.offset }); }}><FolderOpen size={11} /> Analyze</button> : null) },
          ]} />
        </Section>
      )}
      {res.sectionHashes && res.sectionHashes.sections && (
        <Section title="Section hashes" count={res.sectionHashes.sections.length}>
          <DataTable rows={res.sectionHashes.sections} filterable={false} columns={[
            { key: 'name', label: 'Section', width: '7rem', mono: true }, { key: 'md5', label: 'MD5', mono: true }, { key: 'sha256', label: 'SHA-256', mono: true, width: 'minmax(16rem, 2fr)' },
            { key: 'entropy', label: 'Entropy', width: '5.5rem', align: 'right', render: (s) => (s.entropy || 0).toFixed(2) },
          ]} />
        </Section>
      )}
      <Section title="Other structures">
        <GenericValue value={rest(res, ['versionInfo', 'resources', 'sectionHashes', 'anomalies', 'format', 'machine', 'imageBase', 'timeDateStamp'])} onGo={cx.goHex} />
      </Section>
    </>
  );
}

function Authenticode({ res, cx }) {
  const sigs = res.signatures || [];
  return (
    <>
      <KV rows={[['Signed', res.signed ? 'yes' : 'no'], ['Certificate table', res.certTable ? `${formatSize(res.certTable.size || 0)} at offset ${res.certTable.offset}` : 'none'], ...Object.entries(res.checks || {}).map(([k, v]) => [k.replace(/([A-Z])/g, ' $1').toLowerCase(), String(v)])]} />
      <FindingsTable findings={res.findings} />
      {sigs.length > 0 && <Section title="Signatures" count={sigs.length}><GenericValue value={sigs} onGo={cx.goHex} /></Section>}
      {res.authentihash && <Section title="Authenticode hash"><KV rows={[['MD5', res.authentihash.md5], ['SHA-1', res.authentihash.sha1], ['SHA-256', res.authentihash.sha256]]} /></Section>}
    </>
  );
}


const yesNo = (v) => (v === true ? 'yes' : v === false ? 'no' : v == null ? '' : Array.isArray(v) ? (v.length ? v.map((x) => (x && typeof x === 'object' ? x.name || x.id || JSON.stringify(x) : String(x))).join(', ') : 'none') : typeof v === 'object' ? (v.name || v.id || JSON.stringify(v)) : String(v));
const techId = (t) => (t && typeof t === 'object' ? t.id : t);
const kvOf = (obj, keys) => keys.filter(([k]) => obj && obj[k] !== undefined && obj[k] !== null).map(([k, label]) => [label, yesNo(obj[k])]);

function OpenBytes({ cx, data, name, kind }) {
  if (!(data instanceof Uint8Array) || !data.length) return null;
  return (
    <span className="fa-row-actions inline">
      <button type="button" className="fa-copy" onClick={(e) => { e.stopPropagation(); cx.openChild(data.slice(), name, { kind }); }}><FolderOpen size={11} /> Analyze</button>
      <button type="button" className="fa-copy" onClick={(e) => { e.stopPropagation(); download(name, data); }}><Download size={11} /></button>
    </span>
  );
}

function ApiHashes({ res, cx }) {
  if (!res.detected) return <p className="fa-note" title={res.result || ''}>No API hashing detected.</p>;
  return (
    <>
      {res.algorithms.map((alg) => (
        <Section key={alg.id} title={alg.label} count={alg.hits.length}>
          <DataTable rows={alg.hits} filterable={alg.hits.length > 12} columns={[
            { key: 'offset', label: 'Offset', width: '7rem', mono: true, render: (h) => <Offset value={h.offset} onGo={(o) => cx.goHex(o, 4)} /> },
            { key: 'section', label: 'Section', width: '6rem', mono: true },
            { key: 'value', label: 'Value', width: '7.5rem', mono: true },
            { key: 'names', label: 'Resolves to', mono: true, render: (h) => (h.names || []).join(', '), sort: (h) => (h.names || []).join(',') },
          ]} />
          <div className="fa-dim small">score {alg.score}, {alg.distinctValues} distinct values, about {alg.expectedRandom} expected by chance</div>
        </Section>
      ))}
      {(res.moduleHashes || []).length > 0 && <Section title="Module name hashes"><GenericValue value={res.moduleHashes} onGo={cx.goHex} /></Section>}
    </>
  );
}

function Signature({ res, cx }) {
  const sigs = res.signatures || [];
  return (
    <>
      <KV rows={[['Signed', res.signed ? 'yes' : 'no'], ...Object.entries(res.checks || {}).map(([k, v]) => [k.replace(/([A-Z])/g, ' $1').replace(/^./, (c) => c.toUpperCase()), String(v)])]} />
      <FindingsTable findings={res.findings} />
      {sigs.map((sg, i) => (
        <Section key={i} title={`Signature ${i + 1}${sg.depth ? ` (nested, depth ${sg.depth})` : ''}`}>
          {(sg.signers || []).map((sr, j) => (
            <KV key={j} rows={[['Signer', sr.signerName || sr.signerSubject], ['Subject', sr.signerSubject], ['Digest', sr.digestAlgorithm], ['Message digest matches', yesNo(sr.messageDigestMatches)], ['Signed at', sr.signedAt || sr.signingTime], ['Program', sr.opus && (sr.opus.programName || sr.opus.moreInfo)]]} />
          ))}
          {(sg.certificates || []).length > 0 && (
            <DataTable rows={sg.certificates} filterable={false} columns={[
              { key: 'cn', label: 'Common name', width: 'minmax(10rem, 1.4fr)' }, { key: 'issuer', label: 'Issuer', width: 'minmax(12rem, 2fr)' },
              { key: 'serial', label: 'Serial', mono: true, width: '8rem' }, { key: 'notBefore', label: 'Valid from', width: '10.5rem', mono: true }, { key: 'notAfter', label: 'Valid to', width: '10.5rem', mono: true },
              { key: 'selfSigned', label: 'Self-signed', width: '6rem', render: (c) => yesNo(c.selfSigned) },
            ]} />
          )}
        </Section>
      ))}
      {res.authentihash && <Section title="Authenticode hash"><KV rows={[['MD5', res.authentihash.md5], ['SHA-1', res.authentihash.sha1], ['SHA-256', res.authentihash.sha256]]} /></Section>}
    </>
  );
}

function Dotnet({ res, cx }) {
  const asm = res.assembly || {};
  return (
    <>
      <FindingsTable findings={res.findings} />
      <KV rows={[['Assembly', asm.name], ['Version', asm.version], ['Public key token', asm.publicKeyToken], ['Module', res.module && res.module.name], ['MVID', res.module && res.module.mvid], ['Runtime', res.metadata && res.metadata.version], ['CLR flags', res.clrHeader && (res.clrHeader.flagNames || []).join(', ')], ['Types', (res.typeDefs || []).length], ['Methods', (res.methods || []).length]]} />
      {(res.assemblyRefs || []).length > 0 && <Section title="Referenced assemblies" count={res.assemblyRefs.length}><DataTable rows={res.assemblyRefs} filterable={res.assemblyRefs.length > 10} columns={[{ key: 'name', label: 'Name' }, { key: 'version', label: 'Version', width: '8rem', mono: true }, { key: 'publicKeyToken', label: 'Token', width: '11rem', mono: true }]} /></Section>}
      {(res.implMap || []).length > 0 && <Section title="P/Invoke imports" count={res.implMap.length}><GenericValue value={res.implMap} onGo={cx.goHex} /></Section>}
      {(res.resources || []).length > 0 && <Section title="Resources" count={res.resources.length}><GenericValue value={res.resources} onGo={cx.goHex} /></Section>}
      {(res.userStrings || []).length > 0 && <Section title="User strings" count={res.userStrings.length}><GenericValue value={res.userStrings} onGo={cx.goHex} /></Section>}
      <Section title="Metadata tables"><GenericValue value={rest(res, ['findings', 'assembly', 'module', 'assemblyRefs', 'implMap', 'resources', 'userStrings', 'warnings', 'isDotNet'])} onGo={cx.goHex} /></Section>
    </>
  );
}

function CapsAnoms({ caps, anomalies, security }) {
  return (
    <>
      <FindingsTable findings={anomalies} />
      {security && <Section title="Security"><KV rows={Object.entries(security).map(([k, v]) => [k.replace(/([A-Z])/g, ' $1').replace(/^./, (c) => c.toUpperCase()), yesNo(v)])} /></Section>}
      {(caps || []).length > 0 && (
        <Section title="Capabilities" count={caps.length}>
          <DataTable rows={caps} filterable={false} columns={[
            { key: 'capability', label: 'Capability', width: 'minmax(12rem, 1.5fr)', render: (c) => <span title={c.note || undefined}>{c.capability}</span> }, { key: 'technique', label: 'ATT&CK', width: '7rem', sort: (c) => techId(c.technique) || '', render: (c) => (techId(c.technique) ? <a className="fa-tag link" title={c.technique && c.technique.name} href={`https://attack.mitre.org/techniques/${String(techId(c.technique)).replace('.', '/')}/`} target="_blank" rel="noopener noreferrer">{techId(c.technique)}</a> : '') },
            { key: 'evidence', label: 'Evidence', mono: true, render: (c) => (c.evidence || []).map((e) => e.value).join(', '), sort: (c) => (c.evidence || []).length },
          ]} />
        </Section>
      )}
    </>
  );
}

function ElfDeep({ res, cx }) {
  return (
    <>
      <CapsAnoms caps={res.capabilities} anomalies={res.anomalies} security={res.security} />
      {res.packer && <Section title="Packer"><GenericValue value={res.packer} onGo={cx.goHex} /></Section>}
      <Section title="Details"><GenericValue value={rest(res, ['capabilities', 'anomalies', 'security', 'packer', 'segments', 'sections'])} onGo={cx.goHex} /></Section>
    </>
  );
}

function MachoDeep({ res, cx }) {
  const slices = res.arches ? res.arches.map((a) => ({ label: a.cpu, s: a.slice })).filter((x) => x.s) : [{ label: '', s: res }];
  const [pick, setPick] = useState(0);
  const shown = slices.length > 1 ? [slices[Math.min(pick, slices.length - 1)]] : slices;
  return (
    <>
      {slices.length > 1 && <div className="fa-seg fa-slice-pick" role="tablist" aria-label="Architecture slice">{slices.map((x, i) => <button key={i} type="button" role="tab" aria-selected={i === pick} className={i === pick ? 'active' : ''} onClick={() => setPick(i)}>{x.label || `slice ${i + 1}`}</button>)}</div>}
      {shown.map(({ label, s }, i) => (
    <React.Fragment key={i}>
      {label && slices.length === 1 && <h3 className="fa-slice-head">{label}</h3>}
      <CapsAnoms caps={s.capabilities} anomalies={s.anomalies} security={s.security} />
      {s.signature && <Section title="Code signature"><GenericValue value={s.signature} onGo={cx.goHex} /></Section>}
      {s.entitlements && <Section title="Entitlements"><GenericValue value={s.entitlements} onGo={cx.goHex} /></Section>}
      <Section title="Details"><GenericValue value={rest(s, ['capabilities', 'anomalies', 'security', 'signature', 'entitlements', 'commands', 'segments', 'sections'])} onGo={cx.goHex} /></Section>
    </React.Fragment>
      ))}
    </>
  );
}

function Office({ res, cx }) {
  const mods = ((res.vba && res.vba.projects) || []).flatMap((p) => (p.modules || []).map((m) => ({ ...m, container: p.container })));
  const objs = res.objects || [];
  const props = res.properties || {};
  return (
    <>
      <FindingsTable findings={res.findings} />
      <KV rows={[['Format', res.format], ...Object.entries(props.core || {}).map(([k, v]) => [k, String(v)]), ...Object.entries(props.app || {}).map(([k, v]) => [k, String(v)])]} />
      {res.vbaTriage && (res.vbaTriage.autoExec || []).length + Object.keys(res.vbaTriage.suspicious || {}).length > 0 && (
        <Section title="Macro behavior">
          <DataTable filterable={false} rows={[...(res.vbaTriage.autoExec || []).map((x) => ({ group: 'Auto-run', ...x })), ...Object.values(res.vbaTriage.suspicious || {}).flat()]} columns={[
            { key: 'group', label: 'Group', width: '10rem' }, { key: 'keyword', label: 'Keyword', width: '12rem', mono: true }, { key: 'description', label: 'Meaning' },
            { key: 'modules', label: 'Modules', width: '10rem', render: (x) => (x.modules || []).join(', '), sort: (x) => (x.modules || []).length },
          ]} />
        </Section>
      )}
      {mods.map((m, i) => (
        <Section key={i} title={`Macro module ${m.name}`} actions={<CopyBtn small text={m.source || ''} label="Copy" />}>
          <TextBlock text={m.source || '(no source)'} wrap lineNumbers maxHeight={420} />
        </Section>
      ))}
      {objs.length > 0 && (
        <Section title="Embedded objects" count={objs.length}>
          <DataTable rows={objs} filterable={false} columns={[
            { key: 'storage', label: 'Storage', mono: true, width: 'minmax(10rem, 1.5fr)' }, { key: 'clsidName', label: 'Class', width: 'minmax(10rem, 2fr)' },
            { key: 'file', label: 'File', mono: true, render: (o) => (o.native ? o.native.fileName || '' : ''), sort: (o) => (o.native ? o.native.fileName : '') },
            { key: 'size', label: 'Payload', width: '6rem', align: 'right', render: (o) => (o.native && o.native.payload ? formatSize(o.native.payload.length) : ''), sort: (o) => (o.native && o.native.payload ? o.native.payload.length : 0) },
            { key: 'act', label: '', width: '8rem', sort: () => '', render: (o) => <OpenBytes cx={cx} data={o.native && o.native.payload} name={(o.native && o.native.fileName) || 'object.bin'} kind="ole-object" /> },
          ]} />
        </Section>
      )}
      <Section title="Details"><GenericValue value={rest(res, ['findings', 'format', 'properties', 'vba', 'objects', 'vbaTriage', 'hashes', 'size', 'cfb'])} onGo={cx.goHex} /></Section>
    </>
  );
}

function Pdf({ res, cx }) {
  return (
    <>
      <FindingsTable findings={res.findings} />
      <KV rows={[['Version', res.version], ['Objects', res.objectCount], ['Pages', res.pageCount], ['Encryption', res.encryption ? JSON.stringify(res.encryption) : 'none'], ...Object.entries(res.info || {}).map(([k, v]) => [k, String(v)])]} />
      {(res.javascript || []).map((j, i) => (
        <Section key={i} title={`JavaScript in object ${j.object} (${j.trigger || j.where})`} actions={<CopyBtn small text={j.code || ''} label="Copy" />}>
          <TextBlock text={j.code || j.error || ''} wrap maxHeight={360} />
        </Section>
      ))}
      {(res.launches || []).length > 0 && <Section title="Launch actions" count={res.launches.length}><DataTable rows={res.launches} filterable={false} columns={[{ key: 'object', label: 'Object', width: '6rem' }, { key: 'trigger', label: 'Trigger' }, { key: 'file', label: 'File', mono: true }, { key: 'params', label: 'Parameters', mono: true }]} /></Section>}
      {(res.uris || []).length > 0 && <Section title="Links" count={res.uris.length}><DataTable rows={res.uris} filterable={res.uris.length > 10} columns={[{ key: 'object', label: 'Object', width: '6rem' }, { key: 'uri', label: 'URI', mono: true }, { key: 'trigger', label: 'Trigger', width: '14rem' }]} /></Section>}
      {(res.embeddedFiles || []).length > 0 && (
        <Section title="Embedded files" count={res.embeddedFiles.length}>
          <DataTable rows={res.embeddedFiles} filterable={false} columns={[
            { key: 'name', label: 'Name', mono: true }, { key: 'size', label: 'Size', width: '6rem', align: 'right' },
            { key: 'magic', label: 'Content', render: (f) => (f.magic ? f.magic.label : ''), sort: (f) => (f.magic ? f.magic.label : '') },
            { key: 'sha256', label: 'SHA-256', mono: true, width: '9rem', render: (f) => <span className="fa-ioc" title={f.sha256}>{String(f.sha256 || '').slice(0, 12)}<CopyBtn small text={f.sha256 || ''} label="" /></span> },
            { key: 'act', label: '', width: '8rem', sort: () => '', render: (f) => <OpenBytes cx={cx} data={f.data} name={f.name || 'embedded.bin'} kind="pdf-embedded" /> },
          ]} />
        </Section>
      )}
      <Section title="Details"><GenericValue value={rest(res, ['findings', 'javascript', 'launches', 'uris', 'embeddedFiles', 'info', 'version', 'objectCount', 'pageCount', 'encryption', 'keywords'])} onGo={cx.goHex} /></Section>
    </>
  );
}

function Lnk({ res, cx }) {
  const h = res.header || {};
  const st = res.strings || {};
  return (
    <>
      <FindingsTable findings={res.findings} />
      <KV rows={[['Target', res.target || (res.idList && res.idList.path) || (res.linkInfo && res.linkInfo.localBasePath)], ['Arguments', st.arguments], ['Working directory', st.workingDir || st.workingDirectory], ['Description', st.name], ['Icon', st.iconLocation], ['Relative path', st.relativePath], ['Window', h.showCommandName], ['Hot key', h.hotKey], ['Created', h.created], ['Modified', h.modified], ['Accessed', h.accessed], ['Target size', h.fileSize], ['Volume', res.linkInfo && res.linkInfo.volume ? `${res.linkInfo.volume.driveType} ${res.linkInfo.volume.serial || ''} ${res.linkInfo.volume.label || ''}` : '']]} />
      {res.appended && <Section title="Data after the shortcut"><GenericValue value={res.appended} onGo={cx.goHex} /></Section>}
      <Section title="Details"><GenericValue value={rest(res, ['findings', 'header', 'strings', 'target', 'appended'])} onGo={cx.goHex} /></Section>
    </>
  );
}

function Email({ res, cx }) {
  const hv = (n) => { const x = (res.headers || []).find((h) => h.name.toLowerCase() === n); return x ? x.decoded || x.value : ''; };
  const atts = res.attachments || res.flatAttachments || [];
  const v = res.auth && res.auth.verdicts;
  return (
    <>
      <FindingsTable findings={res.findings} />
      <KV rows={[['Subject', res.subject || hv('subject')], ['From', hv('from')], ['Reply-To', hv('reply-to')], ['Return-Path', hv('return-path')], ['To', hv('to')], ['Date', hv('date')], ['Message-ID', hv('message-id')], ['SPF / DKIM / DMARC', v ? `${v.spf || '-'} / ${v.dkim || '-'} / ${v.dmarc || '-'}` : '']]} />
      {atts.length > 0 && (
        <Section title="Attachments" count={atts.length}>
          <DataTable rows={atts} filterable={false} columns={[
            { key: 'name', label: 'Name', mono: true, width: 'minmax(12rem, 2fr)' }, { key: 'declaredType', label: 'Declared type', width: '11rem' },
            { key: 'magic', label: 'Real content', render: (a) => (a.magic ? a.magic.label : ''), sort: (a) => (a.magic ? a.magic.label : '') },
            { key: 'size', label: 'Size', width: '6rem', align: 'right' },
            { key: 'act', label: '', width: '8rem', sort: () => '', render: (a) => <OpenBytes cx={cx} data={a.data} name={a.name || 'attachment.bin'} kind="attachment" /> },
          ]} />
        </Section>
      )}
      {(res.urls || []).length > 0 && <Section title="URLs" count={res.urls.length}><DataTable rows={res.urls} filterable={res.urls.length > 10} columns={[{ key: 'url', label: 'URL', mono: true }, { key: 'host', label: 'Host', width: '12rem', mono: true }]} /></Section>}
      {(res.received || []).length > 0 && <Section title="Received hops" count={res.received.length}><DataTable rows={res.received} filterable={false} columns={[{ key: 'fromDetail', label: 'From', mono: true }, { key: 'by', label: 'By', mono: true }, { key: 'with', label: 'With', width: '6rem' }, { key: 'date', label: 'Date', width: '14rem' }, { key: 'delay', label: 'Delay s', width: '5rem', align: 'right' }]} /></Section>}
      <Section title="Details"><GenericValue value={rest(res, ['findings', 'attachments', 'flatAttachments', 'urls', 'received', 'hops', 'parts', 'headers', 'subject', 'props', 'html', 'rtf', 'rtfHtml'])} onGo={cx.goHex} /></Section>
    </>
  );
}

// Security posture first, everything else generically.
function SecurityFirst({ res, cx }) {
  const sec = res.security || (res.slices && res.slices[0] && res.slices[0].security);
  return (
    <>
      <FindingsTable findings={res.findings} />
      {sec && <Section title="Security"><GenericValue value={sec} onGo={cx.goHex} /></Section>}
      <Section title="Details"><GenericValue value={rest(res, ['security', 'findings'])} onGo={cx.goHex} /></Section>
    </>
  );
}

function syscallColumns(cx, first) {
  return [
    { key: 'address', label: 'Address', width: '8.5rem', mono: true, render: (s) => <Offset value={s.offset} onGo={(o) => cx.goHex(o, 2)}>{`0x${s.address.toString(16)}`}</Offset>, sort: (s) => s.address },
    first,
    { key: 'numberHex', label: 'Number', width: 'minmax(5.5rem, 0.8fr)', mono: true, render: (s) => (s.numberHex || (s.numberKind === 'run time' ? `run time: ${s.numberFrom}` : 'not found')), sort: (s) => (s.number == null ? -1 : s.number) },
    { key: 'name', label: 'Function', width: 'minmax(14rem, 1.4fr)', mono: true },
    { key: 'builds', label: 'Windows builds', width: 'minmax(11rem, 1.6fr)' },
    { key: 'function', label: 'In', width: 'minmax(9rem, 1fr)', mono: true },
  ];
}

function Syscalls({ res, cx }) {
  if (!res.applicable) return <Note>{res.reason}</Note>;
  const strong = res.sites.filter((s) => s.confidence === 'high');
  const low = res.sites.filter((s) => s.confidence !== 'high');
  if (!strong.length && !res.indirect.length && !low.length) return <p className="fa-note">No direct system calls.</p>;
  const ins = { key: 'instruction', label: 'Instruction', width: '11rem', mono: true };
  return (
    <>
      <FindingsTable findings={res.findings} />
      {strong.length > 0 && <Section title="System call sites" count={strong.length}><DataTable rows={strong} filterable={strong.length > 12} columns={syscallColumns(cx, ins)} /></Section>}
      {res.indirect.length > 0 && <Section title="Stubs that jump to the instruction" count={res.indirect.length}><DataTable rows={res.indirect} filterable={res.indirect.length > 12} columns={syscallColumns(cx, { key: 'via', label: 'Continues with', width: '15rem', mono: true })} /></Section>}
      {low.length > 0 && <Section title="Byte matches without a service number" count={low.length}><DataTable rows={low} filterable={low.length > 12} columns={syscallColumns(cx, ins).filter((c) => !['name', 'builds'].includes(c.key))} /></Section>}
      {(res.alternatives || []).length > 0 && <Section title="Same numbers on other builds" count={res.alternatives.length}><DataTable rows={res.alternatives} filterable={res.alternatives.length > 12} columns={[
        { key: 'numberHex', label: 'Number', width: '6rem', mono: true, sort: (a) => a.number },
        { key: 'table', label: 'Table', width: '8rem' },
        { key: 'name', label: 'Function', width: 'minmax(12rem, 1.4fr)', mono: true },
        { key: 'builds', label: 'Windows builds', width: 'minmax(12rem, 2fr)' },
      ]} /></Section>}
      {(res.warnings || []).map((w, i) => <Note key={i}>{w}</Note>)}
    </>
  );
}

function Generic({ res, cx }) {
  if (res == null) return <Note>No result.</Note>;
  const findings = Array.isArray(res.findings) ? res.findings : null;
  return (
    <>
      {findings && <FindingsTable findings={findings} />}
      <GenericValue value={findings ? rest(res, ['findings']) : res} onGo={cx.goHex} />
    </>
  );
}

export const RENDERERS = {
  iocs: Iocs,
  xor: Xor,
  crypto: Crypto,
  peDeep: PeDeep,
  authenticode: Signature,
  elfDeep: ElfDeep,
  machoDeep: MachoDeep,
  dotnet: Dotnet,
  apiHash: ApiHashes,
  syscalls: Syscalls,
  driver: Driver,
  office: Office,
  pdf: Pdf,
  lnk: Lnk,
  email: Email,
  msg: Email,
};

const secs = (ms) => (ms >= 60000 ? `${Math.floor(ms / 60000)} min ${Math.round((ms % 60000) / 1000)} s` : `${Math.max(0, Math.round(ms / 1000))} s`);

/** Status of a slow scan (runs after the fast analyzers, in its own worker, cancellable). */
export function SlowScan({ state, title, ahead, empty, onCancel, onRun }) {
  const [, tick] = useState(0);
  useActiveInterval(() => tick((x) => x + 1), 1000, state.status === 'running');
  const took = state.ended && state.started ? secs(state.ended - state.started) : '';
  if (empty) return <Note>{`Not found${took ? ` (${took})` : ''}.`}</Note>;
  const pct = state.fraction != null ? Math.floor(state.fraction * 100) : null;
  return (
    <div className="fa-slow">
      <div className="fa-slow-head">
        <strong>{title}</strong>
        {state.status === 'running' && <span className="fa-dim">{[state.phase, pct != null ? `${pct}%` : null, secs(Date.now() - state.started)].filter(Boolean).join(' - ')}</span>}
        {state.status === 'waiting' && <span className="fa-dim">Slow scan. Runs after the other analyzers.</span>}
        {state.status === 'queued' && <span className="fa-dim">{ahead ? `Queued after ${ahead}.` : 'Starting.'}</span>}
        {state.status === 'canceled' && <span className="fa-dim">{`Canceled${took ? ` after ${took}` : ''}.`}</span>}
      </div>
      {state.status === 'running' && (
        <div className={`fa-progress ${pct == null ? 'indeterminate' : ''}`} role="progressbar" aria-label={title} aria-valuemin={0} aria-valuemax={100} aria-valuenow={pct ?? undefined}>
          <span style={pct != null ? { width: `${pct}%` } : undefined} />
        </div>
      )}
      {state.status === 'error' && <div className="fa-errbox">{`This scan failed: ${state.error}`}</div>}
      <div className="fa-row-actions">
        {(state.status === 'running' || state.status === 'queued') && <button type="button" className="fa-btn small" onClick={onCancel}>Cancel</button>}
        {state.status === 'waiting' && <button type="button" className="fa-btn small primary" onClick={onRun}>Analyze</button>}
        {(state.status === 'canceled' || state.status === 'error') && <button type="button" className="fa-btn small" onClick={onRun}>Analyze again</button>}
      </div>
    </div>
  );
}

// --- Windows kernel driver ----------------------------------------------------

const attackCell = (a) => {
  if (!a) return '';
  const list = Array.isArray(a) ? a : [a];
  return list.map((t, i) => (typeof t === 'string' ? <span key={i} className="fa-tag">{t}</span>
    : t.url ? <a key={i} className="fa-tag link" href={t.url} target="_blank" rel="noopener noreferrer" title={t.name || ''}>{t.id || t.name}</a>
      : <span key={i} className="fa-tag" title={t.name || ''}>{t.id || t.name}</span>));
};

function Driver({ res, cx }) {
  const [pick, setPick] = useState(null); // { group, name, module }
  const sg = res.signing || {};
  const sigs = sg.signatures || [];
  const vi = (res.versionInfo && res.versionInfo.strings) || {};
  const dev = res.device || {};
  const acc = res.deviceAccess || {};
  const ins = res.instructions || {};
  const insRows = [];
  for (const [key, p] of Object.entries(ins.patterns || {})) for (const h of p.hits || []) insRows.push({ key, label: p.label, ...h });
  const signerFlags = [sg.microsoftHardwareSigned && 'Microsoft hardware signed', sg.crossSigned && 'cross-signed', sg.selfSigned && 'self-signed', sg.testCertificate && 'test certificate'].filter(Boolean);
  return (
    <>
      <div className="fa-split">
        <Section title="Signed by">
          {!sg.available ? <Note>Signature check unavailable.</Note> : !sg.signed ? <p className="fa-danger">Not signed.</p> : (
            <KV rows={[
              ['Signer', sigs.map((x) => x.signer).filter(Boolean).join('; ')],
              ['Issuer', sigs.map((x) => x.issuer).filter(Boolean).join('; ')],
              ['Valid', sigs.map((x) => (x.notBefore || x.notAfter ? `${String(x.notBefore || '').slice(0, 10)} to ${String(x.notAfter || '').slice(0, 10)}` : '')).filter(Boolean).join('; ')],
              ['Timestamp', sigs.map((x) => x.timestamp).filter(Boolean).join('; ') || 'none'],
              ['Signature', sg.checks ? `digest ${sg.checks.fileDigest}, signature ${sg.checks.signatureMath}` : ''],
              ['Kind', signerFlags.join(', ')],
            ]} />
          )}
          {(sg.findings || []).filter((f) => f.severity !== 'info').map((f, i) => <p key={i} className="fa-api-meta"><span className={`fa-sev ${f.severity}`}>{sevLabel(f.severity)}</span>{f.message || f.title}</p>)}
        </Section>
        <Section title="Version info">
          {Object.keys(vi).length ? (
            <KV rows={[['Company', vi.CompanyName], ['Product', vi.ProductName], ['Description', vi.FileDescription], ['File version', vi.FileVersion], ['Original name', vi.OriginalFilename], ['Copyright', vi.LegalCopyright]]} />
          ) : <Note>No version resource.</Note>}
        </Section>
      </div>
      <div className="fa-chips flat">
        <Chip tone={res.confidence === 'high' ? '' : 'warn'} title={(res.detection && res.detection.evidence || []).join('\n')}>{`driver, ${res.confidence} confidence`}</Chip>
        {(res.models || []).map((m) => <Chip key={m.id} title={m.module || ''}>{m.name}</Chip>)}
      </div>
      {(res.findings || []).length > 0 && (
        <Section title="Findings" count={res.findings.length}>
          <DataTable rows={res.findings} filterable={false} columns={[
            { key: 'severity', label: 'Risk', width: '5.5rem', render: sevCell, sort: (x) => ({ critical: -1, high: 0, medium: 1, low: 2, info: 3 }[String(x.severity).toLowerCase()] ?? 4) },
            { key: 'title', label: 'Finding', width: 'minmax(12rem, 1.3fr)' },
            { key: 'rationale', label: 'Why', width: 'minmax(14rem, 2fr)', render: (x) => <span className="fa-ellip" title={x.rationale}>{x.rationale}</span> },
            { key: 'evidence', label: 'Evidence', width: 'minmax(10rem, 1.2fr)', mono: true, render: (x) => (x.evidence || []).join(', '), sort: (x) => (x.evidence || []).join(',') },
            { key: 'attack', label: 'ATT&CK', width: '6rem', render: (x) => attackCell(x.attack), sort: (x) => JSON.stringify(x.attack || '') },
          ]} />
        </Section>
      )}
      <Section title="Device objects">
        <KV rows={[
          ['Creates a device', dev.createsDevice ? 'yes' : 'no'],
          ['Symbolic link', dev.symbolicLink ? 'yes' : 'no'],
          ['Access', <span key="a" title={acc.summary || undefined}><Chip tone={/restrictive/.test(acc.state || '') ? '' : 'warn'}>{acc.state || 'unknown'}</Chip></span>],
        ]} />
        {(dev.names || []).length > 0 && (
          <DataTable rows={dev.names} filterable={false} columns={[
            { key: 'kind', label: 'Kind', width: '8rem' }, { key: 'text', label: 'Name', mono: true },
            { key: 'encoding', label: 'Encoding', width: '7rem' },
            { key: 'offset', label: 'Offset', width: '7rem', mono: true, render: (x) => <Offset value={x.offset} onGo={(o) => cx.goHex(o, (x.text || '').length * (x.encoding === 'UTF-16LE' ? 2 : 1))} /> },
          ]} />
        )}
        {(dev.otherObjectNames || []).length > 0 && <Note>{`Other object names: ${dev.otherObjectNames.map((x) => x.text || x).join(', ')}`}</Note>}
        {(acc.sddl || []).length > 0 && (
          <DataTable rows={acc.sddl} filterable={false} columns={[
            { key: 'sddl', label: 'SDDL', mono: true, width: 'minmax(12rem, 1.4fr)' },
            { key: 'aces', label: 'Granted to', render: (x) => (x.aces || []).map((a) => `${a.sidName || a.sid}: ${a.rights}`).join(', '), sort: () => '' },
          ]} />
        )}
        {(acc.broad || []).length > 0 && <p className="fa-danger">{`Broad access: ${acc.broad.map((x) => (typeof x === 'string' ? x : x.sidName || x.sid || JSON.stringify(x))).join(', ')}`}</p>}
      </Section>
      {(res.capabilities || []).length > 0 && (
        <Section title="Capabilities" count={res.capabilities.length}>
          <div className="fa-capgrid">
            {res.capabilities.map((c) => (
              <div key={c.id} className="fa-cap">
                <div className="fa-cap-head"><strong title={c.gives || undefined}>{c.title}</strong></div>
                <div className="fa-chips">{(c.imports || []).map((im) => (
                  <ApiChip key={im.name} name={im.name} module={im.module} tone={im.signature && im.signature.documented === false ? 'warn' : ''} title={im.note || im.module}
                    active={pick && pick.group === c.id && pick.name === im.name} onPick={(p) => setPick(p ? { ...p, group: c.id } : null)} />
                ))}</div>
                {pick && pick.group === c.id && <ApiDetail name={pick.name} module={pick.module} onClose={() => setPick(null)} />}
              </div>
            ))}
          </div>
        </Section>
      )}
      {(insRows.length > 0 || (ins.idioms || []).length > 0) && (
        <Section title="Privileged instructions" count={insRows.length}>
          {insRows.length > 0 && (
            <DataTable rows={insRows} filterable={insRows.length > 12} columns={[
              { key: 'label', label: 'Instruction', width: 'minmax(12rem, 1.3fr)' },
              { key: 'section', label: 'Section', width: '6rem', mono: true },
              { key: 'offset', label: 'Offset', width: '7rem', mono: true, render: (x) => <Offset value={x.offset} onGo={(o) => cx.goHex(o, 3)} /> },
              { key: 'operand', label: 'Operand', width: '12rem', mono: true, render: (x) => (x.msr ? `${x.msr}${x.msrName ? ` ${x.msrName}` : ''}` : x.register || ''), sort: (x) => x.msr || x.register || '' },
              { key: 'why', label: 'Context', render: (x) => (x.context ? x.why : <span className="fa-dim">{x.why || 'no supporting context'}</span>) },
            ]} />
          )}
          {(ins.idioms || []).length > 0 && <GenericValue value={ins.idioms} name="Idioms" onGo={cx.goHex} />}
          {ins.caveat && <details className="fa-pdbgroup"><summary>How these were found</summary><p className="fa-note">{ins.caveat}</p></details>}
        </Section>
      )}
      {(res.ioctlCandidates || []).length > 0 && (
        <Section title="IOCTL candidates" count={res.ioctlCandidates.length}>
          <DataTable rows={res.ioctlCandidates} filterable={res.ioctlCandidates.length > 12} columns={[
            { key: 'code', label: 'Code', width: '7.5rem', mono: true },
            { key: 'deviceType', label: 'Device', width: '5rem', mono: true },
            { key: 'function', label: 'Function', width: '5.5rem', mono: true },
            { key: 'method', label: 'Method', width: '10rem', mono: true },
            { key: 'access', label: 'Access', width: 'minmax(10rem, 1fr)' },
            { key: 'offsets', label: 'Offsets', width: 'minmax(8rem, 1fr)', mono: true, render: (x) => <span className="fa-offsets">{(x.offsets || []).map((o) => <Offset key={o} value={o} onGo={(v) => cx.goHex(v, 4)} />)}</span>, sort: (x) => x.count || 0 },
          ]} />
        </Section>
      )}
      {(res.warnings || []).length > 0 && <Note>{res.warnings.join(' ')}</Note>}
    </>
  );
}

export function AnalyzerBody({ id, state, cx }) {
  const R = RENDERERS[id] || Generic;
  if (!state) return <p className="fa-pending"><span className="fa-spin" />Analyzing</p>;
  if (state.error) return <div className="fa-errbox">{`This analyzer failed: ${state.error}`}</div>;
  if (!state.fn) return <Note>{`The module ${state.module} has no structured entry point yet; its text report is in the Raw tab.`}</Note>;
  return <R res={state.result} cx={cx} />;
}

/** Whether an analyzer result has anything to show (empty scans stay hidden). */
export function analyzerHasContent(id, state) {
  if (!state || state.missing || (!state.fn && !state.error)) return false;
  if (state.error || !state.result) return true;
  const r = state.result;
  if (id === 'iocs') return (r.indicators || []).some((i) => !(i.tags || []).includes('in high-entropy data'));
  if (id === 'xor') return (r.hits || []).length > 0;
  if (id === 'crypto') return (r.hits || []).length + (r.immediates || []).length + (r.customAlphabets || []).length > 0;
  if (id === 'authenticode') return r.signed || (r.findings || []).some((f) => f.severity !== 'info');
  if (id === 'dotnet') return r.isDotNet !== false;
  if (id === 'goInfo') return (r.blobs || []).some((b) => b.found);
  if (id === 'pyinstaller') return !!r.found;
  if (id === 'rust') return !!r.isRust;
  if (id === 'apiHash') return true;
  if (id === 'syscalls') return (r.sites || []).length + (r.indirect || []).length > 0;
  if (id === 'driver') return !!r.isDriver;
  if (id === 'onenote') return !!r.format || (r.embedded || []).length > 0;
  return true;
}

export function analyzerBadge(id, state) {
  if (!state || !state.result) return null;
  const r = state.result;
  if (id === 'driver') return (r.findings || []).filter((f) => f.severity === 'high' || f.severity === 'medium').length || null;
  if (id === 'iocs') return (r.indicators || []).filter((i) => !(i.tags || []).includes('in high-entropy data')).length; // coincidences inside random data are not counted
  if (id === 'xor') return (r.hits || []).length;
  if (id === 'syscalls') return ((r.sites || []).filter((x) => x.confidence === 'high').length + (r.indirect || []).length) || null;
  if (id === 'crypto') return (r.hits || []).length + (r.immediates || []).length;
  return null;
}
