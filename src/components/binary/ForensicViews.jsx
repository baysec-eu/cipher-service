// File analyzer views for packet captures, SQLite databases, registry hives and
// EVTX logs. Parsed state lives in the forensic worker (lib/forensicView.js);
// these components ask it for rows, payloads and objects.
import React, { useEffect, useMemo, useRef, useState, useCallback } from 'react';
import { Download, FolderOpen, X, ChevronRight, ChevronDown } from 'lucide-react';
import { KV, Section, Note, ErrorBox, Pending, DataTable, Chip, CopyBtn, TextBlock, formatSize, download, useVirtual, PathCell, MidCell } from './ui.jsx';

const fmtTs = (ts) => (ts == null || !Number.isFinite(ts) ? '' : new Date(ts * 1000).toISOString().replace('T', ' ').replace('Z', ''));
const rel = (cap, ts) => (cap && cap.firstTs != null && ts != null ? +(ts - cap.firstTs).toFixed(6) : null);
const csvq = (v) => { const t = v == null ? '' : String(v); return /[",\n\r]/.test(t) ? `"${t.replace(/"/g, '""')}"` : t; };
const toCsv = (cols, rows) => [cols.map(csvq).join(','), ...rows.map((r) => r.map(csvq).join(','))].join('\n');

/** Status of the forensic parse (running / confirm / canceled / error) shown before the result exists. */
export function FxStatus({ fx, label, onRun, onCancel }) {
  if (!fx || fx.status === 'idle' || fx.status === 'running') {
    return (
      <div className="fa-slow">
        <div className="fa-slow-head"><strong>{label}</strong><span className="fa-dim">running</span></div>
        <div className="fa-progress indeterminate" role="progressbar" aria-label={label}><span /></div>
        {onCancel && <div className="fa-row-actions"><button type="button" className="fa-btn small" onClick={onCancel}>Cancel</button></div>}
      </div>
    );
  }
  if (fx.status === 'confirm') {
    return (
      <div className="fa-slow">
        <div className="fa-slow-head"><strong>{`Large capture: ${formatSize(fx.size)}`}</strong><span className="fa-dim">Analysis can take minutes and several GB of memory.</span></div>
        <div className="fa-row-actions"><button type="button" className="fa-btn small primary" onClick={onRun}>Analyze</button></div>
      </div>
    );
  }
  if (fx.status === 'canceled') return <div className="fa-slow"><span className="fa-dim">Canceled.</span><div className="fa-row-actions"><button type="button" className="fa-btn small" onClick={onRun}>Analyze again</button></div></div>;
  if (fx.status === 'error') return <ErrorBox>{fx.error}</ErrorBox>;
  return null;
}

// =========================================================================
// Packet captures
// =========================================================================

function HierBars({ nodes, total, depth = 0 }) {
  return (nodes || []).map((n, i) => (
    <React.Fragment key={`${depth}-${i}-${n.name}`}>
      <div className="fa-hier" style={{ paddingLeft: `${depth * 1.1}rem` }}>
        <span className="fa-hier-name mono">{n.name}</span>
        <span className="fa-hier-bar"><span style={{ width: `${Math.max(0.5, (n.bytes / Math.max(1, total)) * 100)}%` }} /></span>
        <span className="fa-hier-num">{`${n.packets.toLocaleString('en-US')} pkts`}</span>
        <span className="fa-hier-num">{formatSize(n.bytes)}</span>
      </div>
      {n.children && n.children.length > 0 && <HierBars nodes={n.children} total={total} depth={depth + 1} />}
    </React.Fragment>
  ));
}

export function PcapOverview({ v, cx }) {
  const cap = v.capture || {};
  const [fmt, setFmt] = useState('text');
  const [busy, setBusy] = useState(false);
  const totalBytes = (v.hierarchy || []).reduce((a, n) => a + n.bytes, 0);
  const talkers = useMemo(() => (v.endpoints || []).slice().sort((a, b) => b.bytes - a.bytes), [v.endpoints]);
  const iocs = async (save) => {
    setBusy(true);
    try {
      const text = await cx.fx.call('pcapIocs', fmt);
      if (save) download(`${cx.node.name}.iocs.${fmt === 'json' ? 'json' : fmt === 'csv' ? 'csv' : 'txt'}`, text);
      else await navigator.clipboard.writeText(text);
    } finally { setBusy(false); }
  };
  return (
    <>
      <KV rows={[
        ['Format', `${cap.format}${cap.variant ? `, ${cap.variant}` : ''}${cap.version ? ` (version ${cap.version})` : ''}`],
        ['Packets', cap.packets != null ? `${cap.packets.toLocaleString('en-US')} (${formatSize(cap.bytes || 0)} captured)` : ''],
        ['First packet', fmtTs(cap.firstTs)], ['Last packet', fmtTs(cap.lastTs)],
        ['Duration', cap.duration != null ? `${cap.duration.toFixed(3)} s` : ''],
        ['Interfaces', (cap.interfaces || []).map((i) => `${i.linkName}${i.name ? ` ${i.name}` : ''} (snaplen ${i.snaplen})`).join('; ')],
        ['Capture host', [cap.hardware, cap.os, cap.application].filter(Boolean).join(', ')],
        ['Comments', (cap.comments || []).join(' | ')],
        ['Decryption secrets', (cap.decryptionSecrets || []).length ? `${cap.decryptionSecrets.length} block(s) embedded` : ''],
      ]} />
      <div className="fa-toolbar">
        <span className="fa-dim">Save IoCs</span>
        <select className="fa-input narrow" value={fmt} onChange={(e) => setFmt(e.target.value)} aria-label="IoC format">
          <option value="text">Grouped text</option><option value="values">Values only</option><option value="csv">CSV</option><option value="json">JSON</option>
        </select>
        <button type="button" className="fa-copy" disabled={busy} onClick={() => iocs(false)}>Copy</button>
        <button type="button" className="fa-copy" disabled={busy} onClick={() => iocs(true)}><Download size={11} /> Save</button>
      </div>
      <Section title="Protocol hierarchy"><div className="fa-hier-list"><HierBars nodes={v.hierarchy} total={totalBytes} /></div></Section>
      {(v.cleartextAuth || []).length > 0 && (
        <Section title="Cleartext authentication" count={v.cleartextAuth.length}>
          <DataTable rows={v.cleartextAuth} filterable={false} columns={[
            { key: 'protocol', label: 'Protocol', width: '7rem' }, { key: 'method', label: 'Method', width: 'minmax(10rem, 1.4fr)' },
            { key: 'client', label: 'Client', mono: true, width: 'minmax(9rem, 1fr)' }, { key: 'server', label: 'Server', mono: true, width: 'minmax(9rem, 1fr)' },
            { key: 'frames', label: 'Frames', mono: true, render: (x) => (x.frames || []).join(', '), sort: (x) => (x.frames || [])[0] || 0 },
          ]} />
        </Section>
      )}
      <Section title="Top talkers" count={talkers.length}>
        <DataTable rows={talkers} placeholder="Filter endpoints" initialSort={{ key: 'bytes', dir: 'desc' }} columns={[
          { key: 'address', label: 'Address', mono: true, width: 'minmax(10rem, 1.4fr)' },
          { key: 'packets', label: 'Packets', align: 'right', width: '6.5rem' },
          { key: 'bytes', label: 'Bytes', align: 'right', width: '7rem', render: (x) => formatSize(x.bytes) },
          { key: 'txBytes', label: 'Sent', align: 'right', width: '7rem', render: (x) => formatSize(x.txBytes) },
          { key: 'rxBytes', label: 'Received', align: 'right', width: '7rem', render: (x) => formatSize(x.rxBytes) },
          { key: 'private', label: 'Range', width: '6.5rem', render: (x) => (x.private ? 'private' : 'public'), sort: (x) => (x.private ? 1 : 0) },
        ]} />
      </Section>
      {(v.warnings || []).length > 0 && <Section title="Warnings" count={v.warnings.length}><TextBlock text={v.warnings.join('\n')} /></Section>}
    </>
  );
}

function FollowPanel({ sel, cx, onClose }) {
  const [data, setData] = useState(null);
  const [mode, setMode] = useState('ascii');
  const [err, setErr] = useState('');
  useEffect(() => {
    let live = true;
    setData(null); setErr('');
    cx.fx.call('pcapFollow', sel.index, sel.udp).then((d) => { if (live) setData(d); }).catch((e) => { if (live) setErr(e && e.message ? e.message : String(e)); });
    return () => { live = false; };
  }, [sel.index, sel.udp]); // eslint-disable-line react-hooks/exhaustive-deps
  const lines = useMemo(() => {
    if (!data) return [];
    const out = [];
    const offs = [0, 0];
    for (const c of data.chunks) {
      if (c.gap) { out.push({ dir: c.dir, text: `[${c.gap} bytes missing in capture]`, gap: true }); continue; }
      const b = c.data;
      if (mode === 'hex') {
        for (let o = 0; o < b.length; o += 16) {
          let h = '', a = '';
          for (let i = 0; i < 16; i++) { if (o + i < b.length) { h += `${b[o + i].toString(16).padStart(2, '0')} `; const ch = b[o + i]; a += ch >= 32 && ch < 127 ? String.fromCharCode(ch) : '.'; } else h += '   '; if (i === 7) h += ' '; }
          out.push({ dir: c.dir, text: `${(offs[c.dir] + o).toString(16).padStart(8, '0')}  ${h} ${a}` });
        }
      } else if (mode === 'raw') {
        let h = ''; for (let i = 0; i < b.length; i++) h += b[i].toString(16).padStart(2, '0');
        for (let o = 0; o < h.length; o += 96) out.push({ dir: c.dir, text: h.slice(o, o + 96) });
      } else {
        let s = ''; for (let i = 0; i < b.length; i++) { const ch = b[i]; s += (ch >= 32 && ch < 127) || ch === 9 ? String.fromCharCode(ch) : ch === 10 ? '\n' : ch === 13 ? '' : '.'; }
        for (const l of s.split('\n')) out.push({ dir: c.dir, text: l });
      }
      offs[c.dir] += b.length;
    }
    return out;
  }, [data, mode]);
  const H = 520;
  const vt = useVirtual(lines.length, 20, H);
  const save = () => {
    const parts = data.chunks.filter((c) => c.data).map((c) => c.data);
    const n = parts.reduce((a, p) => a + p.length, 0);
    const out = new Uint8Array(n); let o = 0; for (const p of parts) { out.set(p, o); o += p.length; }
    download(`${cx.node.name}.${sel.udp ? 'udp' : 'tcp'}${sel.index}.bin`, out, 'application/octet-stream');
  };
  return (
    <div className="fa-follow">
      <div className="fa-follow-head">
        <strong>{`Follow ${sel.udp ? 'UDP flow' : 'TCP stream'} ${sel.index}`}</strong>
        {data && <span className="mono"><span className="fa-follow-c">{data.client}</span> {'->'} <span className="fa-follow-s">{data.server}</span></span>}
        {data && <span className="fa-dim">{`${formatSize(data.bytes[0])} / ${formatSize(data.bytes[1])}`}</span>}
        <span className="fa-seg">{['ascii', 'hex', 'raw'].map((m) => <button key={m} type="button" className={mode === m ? 'active' : ''} onClick={() => setMode(m)}>{m === 'ascii' ? 'ASCII' : m === 'hex' ? 'Hex' : 'Raw'}</button>)}</span>
        {data && <button type="button" className="fa-copy" onClick={save}><Download size={11} /> Save</button>}
        <button type="button" className="fa-copy" onClick={onClose} title="Close"><X size={11} /></button>
      </div>
      {err && <ErrorBox>{err}</ErrorBox>}
      {!data && !err && <Pending label="Reassembling" />}
      {data && (
        <div className="fa-follow-body" ref={vt.ref} onScroll={vt.onScroll} style={{ height: Math.min(H, lines.length * 20 + 4) }}>
          <div style={{ height: vt.total, position: 'relative' }}>
            {lines.slice(vt.start, vt.end).map((l, k) => <div key={vt.start + k} className={`fa-follow-line ${l.dir ? 's' : 'c'} ${l.gap ? 'gap' : ''}`} style={{ top: vt.y(vt.start + k) }}>{l.text || ' '}</div>)}
          </div>
        </div>
      )}
    </div>
  );
}

export function PcapConversations({ v, cx }) {
  const [sel, setSel] = useState(null);
  const cap = v.capture;
  const rows = useMemo(() => [
    ...(v.streams || []).map((s) => ({ ...s, proto: 'TCP', key: `t${s.index}`, udp: false })),
    ...(v.udpFlows || []).map((s) => ({ ...s, proto: 'UDP', key: `u${s.index}`, udp: true })),
  ], [v.streams, v.udpFlows]);
  return (
    <>
      {sel && <FollowPanel sel={sel} cx={cx} onClose={() => setSel(null)} />}
      <DataTable rows={rows} rowKey={(r) => r.key} placeholder="Filter conversations" onRowClick={(r) => setSel({ index: r.index, udp: r.udp })} maxHeight={560}
        rowClass={(r) => (sel && sel.index === r.index && sel.udp === r.udp ? 'flag' : '')}
        columns={[
          { key: 'proto', label: 'Proto', width: '4.5rem' },
          { key: 'index', label: 'Stream', width: '5rem', align: 'right' },
          { key: 'client', label: 'Client', mono: true, width: 'minmax(10rem, 1.3fr)' },
          { key: 'server', label: 'Server', mono: true, width: 'minmax(10rem, 1.3fr)' },
          { key: 'app', label: 'App', width: '5.5rem' },
          { key: 'packets', label: 'Packets', width: '5.5rem', align: 'right' },
          { key: 'cs', label: 'C to S', width: '6.5rem', align: 'right', render: (r) => formatSize(r.payloadBytes[0]), sort: (r) => r.payloadBytes[0] },
          { key: 'sc', label: 'S to C', width: '6.5rem', align: 'right', render: (r) => formatSize(r.payloadBytes[1]), sort: (r) => r.payloadBytes[1] },
          { key: 'start', label: 'Start', width: '6.5rem', align: 'right', render: (r) => (rel(cap, r.start) ?? ''), sort: (r) => r.start || 0 },
          { key: 'duration', label: 'Duration', width: '6rem', align: 'right', render: (r) => (r.duration != null ? r.duration.toFixed(3) : '') },
        ]} />
    </>
  );
}

export function PcapDns({ v }) {
  const cap = v.capture;
  const rows = (v.dns || []).map((m, i) => ({
    i, frame: m.frame, t: rel(cap, m.ts), src: m.src, dst: m.dst, proto: m.proto, id: m.id, qr: m.qr ? 'response' : 'query',
    name: (m.questions || []).map((q) => q.name).join(', '), type: (m.questions || []).map((q) => q.typeName).join(', '),
    answers: (m.answers || []).map((a) => `${a.typeName || a.type} ${a.data ?? ''}`.trim()).join(', '), rcode: m.rcodeName || (m.rcode ? String(m.rcode) : ''),
  }));
  return (
    <DataTable rows={rows} rowKey={(r) => r.i} placeholder="Filter DNS" columns={[
      { key: 'frame', label: 'Frame', width: '5rem', align: 'right' }, { key: 't', label: 'Time', width: '6.5rem', align: 'right' },
      { key: 'qr', label: 'Kind', width: '6rem' }, { key: 'name', label: 'Name', mono: true, width: 'minmax(12rem, 2fr)' },
      { key: 'type', label: 'Type', width: '5rem' }, { key: 'answers', label: 'Answers', mono: true, width: 'minmax(10rem, 2fr)' },
      { key: 'rcode', label: 'Rcode', width: '6rem' }, { key: 'src', label: 'Source', mono: true, width: 'minmax(7rem, 1fr)' }, { key: 'dst', label: 'Destination', mono: true, width: 'minmax(7rem, 1fr)' },
    ]} />
  );
}

function ObjectActions({ f, cx }) {
  const [err, setErr] = useState('');
  const get = async () => { try { return await cx.fx.call('pcapObject', f.index); } catch (e) { setErr(e.message || String(e)); return null; } };
  return (
    <span className="fa-row-actions inline">
      <button type="button" className="fa-copy" title="Analyze this object" onClick={async (e) => { e.stopPropagation(); const o = await get(); if (o) cx.openChild(o.data, f.name || `object${f.index}`, { kind: 'pcap', what: `${f.source} object`, frame: f.frame }); }}><FolderOpen size={11} /> Analyze</button>
      <button type="button" className="fa-copy" title="Save this object" onClick={async (e) => { e.stopPropagation(); const o = await get(); if (o) download(f.name || `object${f.index}`, o.data, 'application/octet-stream'); }}><Download size={11} /></button>
      {err && <span className="fa-danger">{err}</span>}
    </span>
  );
}

function FilesTable({ files, cx }) {
  return (
    <DataTable rows={files} rowKey={(f) => f.index} placeholder="Filter objects" columns={[
      { key: 'index', label: '#', width: '3.5rem', align: 'right' },
      { key: 'source', label: 'Source', width: '6rem' },
      { key: 'name', label: 'Name', mono: true, width: 'minmax(10rem, 1.6fr)', render: (f) => <span className="fa-ellip" title={f.url || f.path || f.name}>{f.name}</span> },
      { key: 'type', label: 'Detected type', width: 'minmax(9rem, 1.3fr)', render: (f) => <span title={f.contentType ? `declared ${f.contentType}` : ''}>{f.type || 'unknown'}</span> },
      { key: 'size', label: 'Size', width: '6rem', align: 'right', render: (f) => formatSize(f.size) },
      { key: 'sha256', label: 'SHA-256', width: '9rem', mono: true, render: (f) => <span className="fa-ioc" title={f.sha256}>{String(f.sha256).slice(0, 12)}<CopyBtn small text={f.sha256} label="" title="Copy the full SHA-256" /></span> },
      { key: 'frame', label: 'Frame', width: '5rem', align: 'right' },
      { key: 'act', label: '', width: '8.5rem', sort: () => '', render: (f) => <ObjectActions f={f} cx={cx} /> },
    ]} />
  );
}

export function PcapHttp({ v, cx }) {
  const rows = (v.http || []).map((t, i) => ({
    i, stream: t.stream, method: t.req ? t.req.method : '', url: t.req ? `${t.req.host || t.server}${t.req.uri}` : '', status: t.res ? `${t.res.status} ${t.res.reason || ''}`.trim() : '',
    reqSize: t.req ? t.req.bodySize : 0, resSize: t.res ? t.res.bodySize : 0, frame: t.req ? t.req.frame : t.res ? t.res.frame : '', ua: t.req ? t.req.userAgent : '', enc: t.res ? t.res.encoding : '',
    ctype: t.res && t.res.headers ? ((t.res.headers.find((h) => /^content-type$/i.test(h[0])) || [])[1] || '') : '',
  }));
  const objs = (v.files || []).filter((f) => /^HTTP/i.test(f.source));
  return (
    <>
      <DataTable rows={rows} rowKey={(r) => r.i} placeholder="Filter requests" columns={[
        { key: 'frame', label: 'Frame', width: '5rem', align: 'right' }, { key: 'stream', label: 'Stream', width: '5rem', align: 'right' },
        { key: 'method', label: 'Method', width: '5.5rem' }, { key: 'url', label: 'Host and path', mono: true, width: 'minmax(14rem, 3fr)', render: (r) => <span className="fa-ellip" title={r.url}>{r.url}</span> },
        { key: 'status', label: 'Status', width: '7rem' }, { key: 'ctype', label: 'Content type', width: 'minmax(8rem, 1.2fr)' },
        { key: 'resSize', label: 'Response', width: '6.5rem', align: 'right', render: (r) => formatSize(r.resSize) },
        { key: 'ua', label: 'User agent', width: 'minmax(8rem, 1.2fr)', render: (r) => <span className="fa-ellip" title={r.ua}>{r.ua}</span> },
      ]} />
      {objs.length > 0 && <Section title="Objects" count={objs.length}><FilesTable files={objs} cx={cx} /></Section>}
    </>
  );
}

export function PcapTls({ v, cx }) {
  const [err, setErr] = useState('');
  const rows = (v.tls || []).map((t, i) => ({ ...t, i, alpnText: (t.alpn || []).join(', ') }));
  const certs = rows.filter((t) => (t.certificates || []).length);
  const openCert = async (t, c, k) => {
    try { const der = await cx.fx.call('pcapCert', t.stream, c.sha1, c.size); cx.openChild(der, `${t.sni || t.server.replace(/:\d+$/, '')}-cert${k}.der`, { kind: 'pcap', what: 'TLS certificate', frame: t.frame }); } catch (e) { setErr(e.message || String(e)); }
  };
  return (
    <>
      <DataTable rows={rows} rowKey={(r) => r.i} placeholder="Filter sessions" columns={[
        { key: 'stream', label: 'Stream', width: '5rem', align: 'right' }, { key: 'server', label: 'Server', mono: true, width: 'minmax(9rem, 1.2fr)' },
        { key: 'sni', label: 'SNI', mono: true, width: 'minmax(9rem, 1.4fr)' }, { key: 'version', label: 'Version', width: '6.5rem', render: (t) => t.version || t.offeredVersion || '' },
        { key: 'cipher', label: 'Cipher', mono: true, width: 'minmax(10rem, 1.6fr)', render: (t) => <span className="fa-ellip" title={t.cipher}>{t.cipher}</span> },
        { key: 'alpnText', label: 'ALPN', width: '6rem' },
        { key: 'ja3', label: 'JA3', mono: true, width: '9rem', render: (t) => (t.ja3 ? <span className="fa-ioc" title={t.ja3Full}>{t.ja3.slice(0, 10)}<CopyBtn small text={t.ja3} label="" title="Copy JA3" /></span> : '') },
        { key: 'ja4', label: 'JA4', mono: true, width: 'minmax(10rem, 1.3fr)', render: (t) => (t.ja4 ? <span className="fa-ioc">{t.ja4}<CopyBtn small text={t.ja4} label="" title="Copy JA4" /></span> : '') },
        { key: 'ja4s', label: 'JA4S', mono: true, width: 'minmax(8rem, 1fr)', render: (t) => t.ja4s || t.ja3s || '' },
      ]} />
      {err && <ErrorBox>{err}</ErrorBox>}
      {certs.length > 0 && (
        <Section title="Certificates" count={certs.reduce((a, t) => a + t.certificates.length, 0)}>
          <DataTable rows={certs.flatMap((t) => t.certificates.map((c, k) => ({ ...c, t, k, key: `${t.i}-${k}` })))} rowKey={(r) => r.key} filterable={false} columns={[
            { key: 'server', label: 'Server', mono: true, width: 'minmax(9rem, 1fr)', render: (r) => r.t.sni || r.t.server, sort: (r) => r.t.sni || r.t.server },
            { key: 'subject', label: 'Subject', width: 'minmax(12rem, 2fr)', render: (r) => <span className="fa-ellip" title={r.subject}>{r.subject}</span> },
            { key: 'issuer', label: 'Issuer', width: 'minmax(10rem, 1.6fr)', render: (r) => <span className="fa-ellip" title={r.issuer}>{r.issuer}</span> },
            { key: 'validity', label: 'Valid', width: '12rem', mono: true, render: (r) => `${String(r.notBefore || '').slice(0, 10)} to ${String(r.notAfter || '').slice(0, 10)}`, sort: (r) => r.notAfter || '' },
            { key: 'flags', label: '', width: '6.5rem', render: (r) => (r.selfSigned ? <Chip tone="warn">self-signed</Chip> : ''), sort: (r) => (r.selfSigned ? 1 : 0) },
            { key: 'act', label: '', width: '6.5rem', sort: () => '', render: (r) => <button type="button" className="fa-copy" onClick={(e) => { e.stopPropagation(); openCert(r.t, r, r.k); }}><FolderOpen size={11} /> Analyze</button> },
          ]} />
        </Section>
      )}
    </>
  );
}

export function PcapFiles({ v, cx }) {
  if (!(v.files || []).length) return <Note>No objects carved from the traffic.</Note>;
  return <FilesTable files={v.files} cx={cx} />;
}

const PROTO_KEYS = ['ssh', 'smb', 'ftp', 'smtp', 'pop3', 'imap', 'telnet', 'kerberos', 'ldap', 'dhcp', 'snmp', 'ntp', 'sip', 'ics', 'tftp', 'quic', 'http2', 'arp', 'icmp', 'sctp', 'tunnels'];
const flat = (o, p = '', out = {}) => {
  for (const [k, x] of Object.entries(o || {})) {
    const key = p ? `${p}.${k}` : k;
    if (x && typeof x === 'object' && !Array.isArray(x) && !('byteLength' in x)) flat(x, key, out);
    else out[key] = Array.isArray(x) ? (x.length && typeof x[0] === 'object' ? `${x.length} item(s)` : x.join(', ')) : x && typeof x === 'object' ? `${x.byteLength} bytes` : x;
  }
  return out;
};
export function PcapProtocols({ v }) {
  const present = PROTO_KEYS.filter((k) => Array.isArray(v[k]) && v[k].length);
  if (!present.length) return <Note>No further protocol records.</Note>;
  return present.map((k) => {
    const rows = v[k].map((x, i) => ({ i, ...flat(x) }));
    const cols = [...new Set(rows.flatMap((r) => Object.keys(r)))].filter((c) => c !== 'i').slice(0, 14);
    return (
      <Section key={k} title={k.toUpperCase()} count={rows.length}>
        <DataTable rows={rows} rowKey={(r) => r.i} filterable={rows.length > 10} columns={cols.map((c) => ({ key: c, label: c, width: 'minmax(6rem, 1fr)', render: (r) => <span className="fa-ellip" title={r[c] == null ? '' : String(r[c])}>{r[c] == null ? '' : String(r[c])}</span> }))} />
      </Section>
    );
  });
}

export function PcapFilter({ v, cx }) {
  const [expr, setExpr] = useState('');
  const [res, setRes] = useState(null);
  const [err, setErr] = useState('');
  const [busy, setBusy] = useState(false);
  const run = async () => {
    setBusy(true); setErr('');
    try { setRes(await cx.fx.call('pcapFilter', expr)); } catch (e) { setErr(e.message || String(e)); setRes(null); }
    setBusy(false);
  };
  useEffect(() => { run(); }, []); // eslint-disable-line react-hooks/exhaustive-deps
  const save = async () => {
    try { const o = await cx.fx.call('pcapFilterSave', expr); download(`${cx.node.name.replace(/\.[^.]+$/, '')}.filtered.${o.ext}`, o.data, 'application/vnd.tcpdump.pcap'); } catch (e) { setErr(e.message || String(e)); }
  };
  const rows = res ? res.rows.map((r) => ({ no: r[0], t: r[1], src: r[2], dst: r[3], proto: r[4], len: r[5], info: r[6] })) : [];
  return (
    <>
      <div className="fa-toolbar">
        <input className="fa-input mono" placeholder="tcp.port == 443 and ip.addr == 10.0.0.0/8" value={expr} onChange={(e) => setExpr(e.target.value)} onKeyDown={(e) => { if (e.key === 'Enter') run(); }} aria-label="Display filter" />
        <button type="button" className="fa-btn small primary" onClick={run} disabled={busy}>Apply</button>
        <button type="button" className="fa-copy" onClick={save} disabled={busy || !res || !res.rows.length}><Download size={11} /> Save filtered capture</button>
        {res && <span className="fa-count">{`${res.rows.length.toLocaleString('en-US')} of ${res.total.toLocaleString('en-US')} packets`}</span>}
      </div>
      {err && <ErrorBox>{err}</ErrorBox>}
      {busy && !res && <Pending label="Filtering" />}
      {res && (
        <DataTable rows={rows} rowKey={(r) => r.no} filterable={false} maxHeight={600} columns={[
          { key: 'no', label: 'No.', width: '5.5rem', align: 'right' }, { key: 't', label: 'Time', width: '7rem', align: 'right' },
          { key: 'src', label: 'Source', mono: true, width: 'minmax(8rem, 1fr)' }, { key: 'dst', label: 'Destination', mono: true, width: 'minmax(8rem, 1fr)' },
          { key: 'proto', label: 'Protocol', width: '6.5rem' }, { key: 'len', label: 'Length', width: '5.5rem', align: 'right' },
          { key: 'info', label: 'Info', width: 'minmax(14rem, 3fr)', render: (r) => <span className="fa-ellip" title={r.info}>{r.info}</span> },
        ]} />
      )}
    </>
  );
}

export function PcapUsb({ v }) {
  return (v.usbKeyboards || []).map((k) => (
    <Section key={k.key} title={`Keyboard ${k.key}`} count={k.strokes}>
      {k.error ? <ErrorBox>{k.error}</ErrorBox> : (
        <>
          <KV rows={[['Reports', k.reports], ['Keystrokes', k.strokes]]} />
          <div className="fa-sub">Typed text</div><TextBlock text={k.typed} />
          <div className="fa-sub">Key sequence</div><TextBlock text={k.keys} />
        </>
      )}
    </Section>
  ));
}

// =========================================================================
// SQLite
// =========================================================================

export function SqliteTables({ s, cx }) {
  const tables = (s.objects || []).filter((o) => o.type === 'table');
  const [name, setName] = useState(tables[0] ? tables[0].name : null);
  const [data, setData] = useState(null);
  const [err, setErr] = useState('');
  useEffect(() => {
    if (!name) return undefined;
    let live = true;
    setData(null); setErr('');
    cx.fx.call('sqliteTable', name).then((d) => { if (live) setData(d); }).catch((e) => { if (live) setErr(e.message || String(e)); });
    return () => { live = false; };
  }, [name]); // eslint-disable-line react-hooks/exhaustive-deps
  const rows = useMemo(() => (data ? data.rows.map((r, i) => { const o = { __i: i }; r.forEach((x, k) => { o[`c${k}`] = x; }); return o; }) : []), [data]);
  const h = s.header || {};
  return (
    <>
      <KV compact rows={[['Page size', h.pageSize], ['Pages', h.dbSizePages], ['Free pages', h.freelistPages], ['Encoding', { 1: 'UTF-8', 2: 'UTF-16LE', 3: 'UTF-16BE' }[h.textEncodingCode] || h.textEncodingCode], ['Written by', h.sqliteVersion ? `SQLite ${Math.floor(h.sqliteVersion / 1e6)}.${Math.floor(h.sqliteVersion / 1e3) % 1000}.${h.sqliteVersion % 1000}` : ''], ['Objects', (s.objects || []).length]]} />
      <div className="fa-sql">
        <div className="fa-sql-list">
          {(s.objects || []).map((o) => (
            <button key={`${o.type}:${o.name}`} type="button" className={`fa-sql-item ${o.name === name ? 'active' : ''} ${o.type !== 'table' ? 'dim' : ''}`} disabled={o.type !== 'table'} title={o.sql} onClick={() => setName(o.name)}>
              <span className="mono">{o.name}</span><span className="fa-dim">{o.type === 'table' ? (o.rows ?? '') : o.type}</span>
            </button>
          ))}
        </div>
        <div className="fa-sql-grid">
          {!s.structured && <Note>Row decoding is unavailable in this build.</Note>}
          {err && <ErrorBox>{err}</ErrorBox>}
          {name && !data && !err && s.structured && <Pending label="Reading rows" />}
          {data && (
            <DataTable rows={rows} rowKey={(r) => r.__i} placeholder={`Filter ${name}`} maxHeight={560}
              toolbar={<button type="button" className="fa-copy" onClick={() => download(`${name}.csv`, toCsv(data.columns, data.rows), 'text/csv')}><Download size={11} /> CSV</button>}
              columns={data.columns.map((c, k) => ({ key: `c${k}`, label: c, mono: true, width: k === 0 ? '5rem' : 'minmax(7rem, 1fr)', render: (r) => (r[`c${k}`] == null ? <span className="fa-dim">NULL</span> : <span className="fa-ellip" title={String(r[`c${k}`])}>{String(r[`c${k}`])}</span>), sort: (r) => r[`c${k}`] ?? '' }))} />
          )}
        </div>
      </div>
    </>
  );
}

export function SqliteFree({ cx }) {
  const [rows, setRows] = useState(null);
  const [err, setErr] = useState('');
  useEffect(() => { cx.fx.call('sqliteFree').then(setRows).catch((e) => setErr(e.message || String(e))); }, []); // eslint-disable-line react-hooks/exhaustive-deps
  if (err) return <ErrorBox>{err}</ErrorBox>;
  if (!rows) return <Pending label="Scanning free space" />;
  if (!rows.length) return <Note>No non-zero free space: no traces of deleted records.</Note>;
  return (
    <DataTable rows={rows.map((r, i) => ({ ...r, i }))} rowKey={(r) => r.i} placeholder="Filter text" columns={[
      { key: 'page', label: 'Page', width: '5rem', align: 'right' }, { key: 'kind', label: 'Region', width: '7.5rem' },
      { key: 'offset', label: 'Offset', width: '7rem', mono: true, render: (r) => <button type="button" className="fa-off" title="Show in hex view" onClick={(e) => { e.stopPropagation(); cx.goHex(r.offset, r.length); }}>{`0x${r.offset.toString(16)}`}</button> },
      { key: 'length', label: 'Bytes', width: '5.5rem', align: 'right' },
      { key: 'text', label: 'Recovered text', mono: true, width: 'minmax(16rem, 4fr)', render: (r) => <span className="fa-ellip" title={r.ascii}>{r.text}</span> },
    ]} />
  );
}

// =========================================================================
// Registry hive
// =========================================================================

export function RegistryView({ h, cx }) {
  const [kids, setKids] = useState({}); // offset -> children rows
  const [open, setOpen] = useState(() => new Set([h.root.offset]));
  const [sel, setSel] = useState({ chain: [h.root.offset], names: [h.root.name], key: h.root });
  const [vals, setVals] = useState(null);
  const [q, setQ] = useState('');
  const [hits, setHits] = useState(null);
  const loadKids = useCallback(async (off) => {
    if (kids[off]) return kids[off];
    const list = await cx.fx.call('regChildren', off);
    setKids((k) => ({ ...k, [off]: list }));
    return list;
  }, [kids, cx.fx]);
  useEffect(() => { loadKids(h.root.offset); }, []); // eslint-disable-line react-hooks/exhaustive-deps
  useEffect(() => { let live = true; setVals(null); cx.fx.call('regValues', sel.key.offset).then((v) => { if (live) setVals(v); }); return () => { live = false; }; }, [sel.key.offset]); // eslint-disable-line react-hooks/exhaustive-deps
  // flatten the expanded tree into rows
  const rows = useMemo(() => {
    const out = [];
    const walk = (k, depth, chain, names) => {
      out.push({ k, depth, chain, names });
      if (open.has(k.offset) && kids[k.offset]) for (const c of kids[k.offset]) walk(c, depth + 1, [...chain, c.offset], [...names, c.name]);
    };
    walk(h.root, 0, [h.root.offset], [h.root.name]);
    return out;
  }, [open, kids, h.root]);
  const vt = useVirtual(rows.length, 24, 560);
  const toggle = async (r) => {
    const n = new Set(open);
    if (n.has(r.k.offset)) n.delete(r.k.offset); else { await loadKids(r.k.offset); n.add(r.k.offset); }
    setOpen(n);
  };
  const reveal = async (hit) => {
    const n = new Set(open);
    let names = [h.root.name], key = h.root;
    for (let i = 0; i < hit.chain.length - 1; i++) {
      const list = await loadKids(hit.chain[i]);
      n.add(hit.chain[i]);
      const next = list.find((x) => x.offset === hit.chain[i + 1]);
      if (!next) break;
      names = [...names, next.name]; key = next;
    }
    setOpen(n);
    setSel({ chain: hit.chain, names, key });
  };
  const search = async () => { if (!q.trim()) { setHits(null); return; } setHits(await cx.fx.call('regSearch', q.trim())); };
  const path = sel.names.join('\\');
  return (
    <>
      <div className="fa-toolbar">
        <input className="fa-input" placeholder="Search keys, value names and data" value={q} onChange={(e) => setQ(e.target.value)} onKeyDown={(e) => { if (e.key === 'Enter') search(); }} aria-label="Search the hive" />
        <button type="button" className="fa-btn small" onClick={search}>Search</button>
        {hits && <span className="fa-count">{`${hits.length} match${hits.length === 1 ? '' : 'es'}`}</span>}
      </div>
      {hits && hits.length > 0 && (
        <div className="fa-reg-hits">{hits.slice(0, 500).map((x, i) => <button key={i} type="button" className="fa-dz-link mono" onClick={() => reveal(x)}>{`${x.path}  (${x.what})`}</button>)}</div>
      )}
      <div className="fa-pathbar"><span className="mono">{path}</span><CopyBtn small text={path} label="" title="Copy the key path" /><span className="fa-dim">{sel.key.lastWritten ? `last written ${sel.key.lastWritten.replace('T', ' ').replace('.000Z', 'Z')}` : ''}</span></div>
      <div className="fa-reg">
        <div className="fa-reg-tree" ref={vt.ref} onScroll={vt.onScroll}>
          <div style={{ height: vt.total, position: 'relative' }}>
            {rows.slice(vt.start, vt.end).map((r, k) => (
              <div key={r.chain.join('/')} className={`fa-reg-row ${r.k.offset === sel.key.offset ? 'active' : ''}`} style={{ top: vt.y(vt.start + k), paddingLeft: `${0.4 + r.depth * 1}rem` }} title={r.k.lastWritten ? `last written ${r.k.lastWritten}` : ''}>
                {r.k.subkeys ? <button type="button" className="fa-reg-tw" aria-label={open.has(r.k.offset) ? 'Collapse' : 'Expand'} onClick={() => toggle(r)}>{open.has(r.k.offset) ? <ChevronDown size={12} /> : <ChevronRight size={12} />}</button> : <span className="fa-reg-tw" />}
                <button type="button" className="fa-reg-name" onClick={() => setSel({ chain: r.chain, names: r.names, key: r.k })}>{r.k.name}</button>
                {r.k.values > 0 && <span className="fa-dim">{r.k.values}</span>}
              </div>
            ))}
          </div>
        </div>
        <div className="fa-reg-vals">
          {!vals ? <Pending label="Reading values" /> : !vals.length ? <Note>No values.</Note> : (
            <DataTable rows={vals.map((x, i) => ({ ...x, i }))} rowKey={(x) => x.i} filterable={vals.length > 12} columns={[
              { key: 'name', label: 'Name', mono: true, width: 'minmax(8rem, 1fr)' }, { key: 'type', label: 'Type', width: '8.5rem' },
              { key: 'size', label: 'Size', width: '5rem', align: 'right' },
              { key: 'data', label: 'Data', mono: true, width: 'minmax(12rem, 2.5fr)', render: (x) => <span className="fa-ellip" title={x.data}>{x.data}<CopyBtn small text={x.data} label="" title="Copy the data" /></span> },
            ]} />
          )}
        </div>
      </div>
    </>
  );
}

// =========================================================================
// EVTX
// =========================================================================

export function EvtxView({ e, cx }) {
  const [sel, setSel] = useState(null);
  const [rec, setRec] = useState(null);
  const [fmt, setFmt] = useState('xml');
  useEffect(() => { if (sel == null) return undefined; let live = true; setRec(null); cx.fx.call('evtxRecord', sel).then((r) => { if (live) setRec(r); }); return () => { live = false; }; }, [sel]); // eslint-disable-line react-hooks/exhaustive-deps
  const pretty = (xml) => String(xml || '').replace(/></g, '>\n<');
  return (
    <>
      <KV compact rows={[['Records', e.rows.length], ['Chunks', e.chunks], ['Version', e.header && e.header.majorVersion != null ? `${e.header.majorVersion}.${e.header.minorVersion}` : '']]} />
      <DataTable rows={e.rows} rowKey={(r) => r.i} placeholder="Filter records" onRowClick={(r) => setSel(r.i)} maxHeight={480} columnFilters
        rowClass={(r) => (r.i === sel ? 'flag' : '')}
        toolbar={<button type="button" className="fa-copy" onClick={() => download(`${cx.node.name}.csv`, toCsv(['record', 'time', 'event id', 'provider', 'level', 'computer', 'channel', 'summary'], e.rows.map((r) => [r.recordId, r.time, r.eventId, r.provider, r.level, r.computer, r.channel, r.summary])), 'text/csv')}><Download size={11} /> CSV</button>}
        columns={[
          { key: 'recordId', label: 'Record', width: '5.5rem', align: 'right', sort: (r) => Number(r.recordId) },
          { key: 'time', label: 'Time (UTC)', mono: true, width: '11.6rem', render: (r) => <span className="fa-ellip" title={r.time}>{String(r.time || '').slice(0, 19).replace('T', ' ')}</span> },
          { key: 'eventId', label: 'Event ID', width: '5.6rem', align: 'right', sort: (r) => Number(r.eventId) || 0 },
          { key: 'provider', label: 'Provider', width: 'minmax(12rem, 1.4fr)', render: (r) => <MidCell text={r.provider} tail={12} /> },
          { key: 'level', label: 'Level', width: '6.6rem', hideBelow: 760 },
          { key: 'summary', label: 'Summary', width: 'minmax(16rem, 3fr)', render: (r) => <span className="fa-ellip" title={r.summary || r.computer}>{r.summary || r.computer}</span> },
        ]} />
      {sel != null && (
        <Section title={`Record ${e.rows[sel] ? e.rows[sel].recordId : ''}`} actions={(
          <><span className="fa-seg">{['xml', 'json'].map((m) => <button key={m} type="button" className={fmt === m ? 'active' : ''} onClick={() => setFmt(m)}>{m.toUpperCase()}</button>)}</span>{rec && <CopyBtn small text={fmt === 'xml' ? pretty(rec.xml) : JSON.stringify({ recordId: rec.recordId, written: rec.written, ...rec.fields }, null, 2)} label="Copy" />}</>
        )}>
          {!rec ? <Pending /> : <TextBlock text={fmt === 'xml' ? pretty(rec.xml) : JSON.stringify({ recordId: rec.recordId, written: rec.written, ...rec.fields }, null, 2)} />}
        </Section>
      )}
    </>
  );
}

// =========================================================================
// Artifact operations (prefetch, MFT, jump lists, minidump, utmp, SQLite WAL)
// =========================================================================

const TIME_KEY = /time|created|modified|accessed|timestamp|written/i;
const PATH_KEY = /path|pdb|name/i;
const RIGHT_KEY = /^(entry|sequence|size|pid|frame|index|count|streams|commit|page|mftEntry|mftSequence)$/;
/** Table columns from the rows: width from header and content, paths cut on the left, times short with the full value as tooltip. */
function opColumns(table) {
  const rows = table.rows || [];
  const keys = Object.keys(rows[0] || {}).filter((k) => k !== '__i' && k !== 'offset');
  const sample = rows.slice(0, 400);
  return keys.map((k) => {
    const label = (table.columns && table.columns[k]) || k.replace(/([a-z])([A-Z])/g, '$1 $2');
    const vals = sample.map((r) => (r[k] == null ? '' : String(r[k])));
    const time = TIME_KEY.test(k);
    const path = !time && PATH_KEY.test(k) && vals.some((x) => /[\\/]/.test(x));
    const long = path || /notes|summary/i.test(k);
    const maxLen = Math.min(40, Math.max(0, ...vals.map((x) => (time && x ? 19 : x.length))));
    // headers are small caps (about 0.5rem per letter), cells mono (about 0.56rem per character)
    const rem = Math.max(label.length * 0.52 + 1.3, maxLen * 0.53 + 1.3);
    // long identifiers (GUIDs, hashes) take their full width only when the row has room for it
    const width = path ? 'minmax(10rem, 3fr)' : long ? 'minmax(6rem, 2fr)' : maxLen > 24 ? `minmax(7rem, ${rem.toFixed(1)}rem)` : `${rem.toFixed(1)}rem`;
    const shown = (r) => { const x = r[k] == null ? '' : String(r[k]); return time && x.length > 19 ? x.slice(0, 19).replace('T', ' ') : x; };
    return {
      key: k, label, width, hideBelow: (table.hideBelow && table.hideBelow[k]) || (!long && !time && maxLen > 24 && keys.some((x) => x !== k && PATH_KEY.test(x)) ? 1200 : undefined), mono: time || path || /base|address|host|pdb/.test(k), align: RIGHT_KEY.test(k) ? 'right' : undefined,
      render: path ? (r) => <PathCell text={r[k]} /> : (r) => <span className="fa-ellip" title={String(r[k] ?? '')}>{shown(r)}</span>,
      sort: (r) => r[k] ?? '',
    };
  });
}

/** One table row with every field, copyable; rows with a file offset can be shown in the hex view. */
function RecordDetail({ row, labels, cx }) {
  const fields = Object.entries(row).filter(([k]) => k !== '__i');
  const text = fields.map(([k, x]) => `${labels[k] || k}: ${x == null ? '' : String(x)}`).join('\n');
  return (
    <>
      <KV compact rows={fields.map(([k, x]) => [labels[k] || k.replace(/([a-z])([A-Z])/g, '$1 $2'), x == null ? '' : String(x)])} />
      <div className="fa-row-actions">
        <CopyBtn small text={text} label="Copy" />
        {typeof row.offset === 'number' && <button type="button" className="fa-copy" onClick={() => cx.goHex(row.offset, 16)}>Show in hex</button>}
      </div>
    </>
  );
}

/** Output of an artifact operation: structured table; the text report (with its own parameters) under a disclosure. */
export function OpReport({ v, cx, onRerun }) {
  const [vals, setVals] = useState(() => Object.fromEntries((v.params || []).filter((p) => p.label).map((p) => [p.id, p.value])));
  const [busy, setBusy] = useState(false);
  const controls = (v.params || []).filter((p) => p.label && (p.type === 'select' || p.type === 'number'));
  const apply = async () => { setBusy(true); try { await onRerun(vals); } finally { setBusy(false); } };
  const rows = useMemo(() => (v.table && v.table.rows ? v.table.rows.map((r, i) => ({ ...r, __i: i })) : []), [v.table]);
  const columns = useMemo(() => (v.table && !v.table.error ? opColumns(v.table) : []), [v.table]);
  if (v.error) return <ErrorBox>{v.error}</ErrorBox>;
  const textTools = (
    <div className="fa-toolbar">
      {controls.map((p) => (
        <label key={p.id} className="fa-dz-field">{p.label}
          {p.type === 'select'
            ? <select className="fa-input narrow" value={vals[p.id] ?? ''} onChange={(e) => setVals((x) => ({ ...x, [p.id]: e.target.value }))}>{(p.options || []).map((o) => <option key={o.value} value={o.value}>{o.label}</option>)}</select>
            : <input className="fa-input narrow" type="number" value={vals[p.id] ?? ''} onChange={(e) => setVals((x) => ({ ...x, [p.id]: Number(e.target.value) }))} />}
        </label>
      ))}
      {controls.length > 0 && <button type="button" className="fa-btn small" onClick={apply} disabled={busy}>Apply</button>}
      <CopyBtn small text={v.text} label="Copy as text" />
      <button type="button" className="fa-copy" onClick={() => download(`${cx.node.name}.${v.opId}.txt`, v.text)}><Download size={11} /> Save</button>
    </div>
  );
  const hasTable = v.table && !v.table.error;
  return (
    <>
      {hasTable && (
        <>
          <KV compact rows={Object.entries(v.table.meta || {}).filter(([, x]) => x !== '' && x != null).map(([k, x]) => [k, String(x)])} />
          {v.table.truncated && (
            <div className="fa-warnline">{`Showing the first ${v.table.truncated.shown.toLocaleString('en-US')} of ${v.table.truncated.total.toLocaleString('en-US')} records (a larger table needs more memory)`}
              <button type="button" className="fa-copy" onClick={() => onRerun({ ...vals, __allRows: true })} disabled={busy}>Show all</button>
            </div>
          )}
          <Section title={v.table.title || 'Records'} count={rows.length}>
            <DataTable rows={rows} rowKey={(r) => r.__i} placeholder="Filter" maxHeight={600} columnToggle={columns.length > 5} columnFilters
              detail={(r) => <RecordDetail row={r} labels={(v.table && v.table.columns) || {}} cx={cx} />}
              columns={columns} />
          </Section>
          <details className="fa-pdbgroup"><summary>Report text</summary>{textTools}<TextBlock text={v.text} wrap={false} lineNumbers maxHeight={520} /></details>
        </>
      )}
      {!hasTable && <>{textTools}<TextBlock text={v.text} wrap={false} lineNumbers maxHeight={680} /></>}
    </>
  );
}
