// Packet capture analysis operations (text reports) and the structured entry
// point for the File Analyzer.  Everything runs locally on the given bytes.
import { toBytes, bytesToBase64, bytesToHex } from '../binary/binUtils.js';
import { analyzePcap, DEFAULT_MAX_DECODED, FINDING_HEURISTICS, isPrivateIp, ep } from './pcapAnalyze.js';
import { detectFormat, writeCapture, unwrapCapture, wrapperOf } from './pcapReader.js';
import { redactText, isSensitiveHeader, maskHeaderValue, streamRanges, datagramRanges, maskChunk, redactBytesAsText } from './pcapRedact.js';
import { dirData } from './pcapTcp.js';
import { parseFilter, filterPackets, infoLine, protoLabel } from './pcapFilter.js';
import { decodeKeyboard, decodeMouse } from './pcapUsb.js';
import { etypeName } from './pcapProto.js';
import { DNS_TUNNEL_THRESHOLDS } from './pcapDns.js';
import { trimEndWhitespace } from '../util/trimEnd.js';

export { analyzePcap, detectFormat };

// --- input + cache -----------------------------------------------------------
let cache = { input: null, max: 0, result: null };

/** Reuse an analysis already computed for these bytes (File Analyzer worker), so the text ops do not re-parse. */
export function primeAnalysis(input, result, maxDecodedMb) {
  const max = (Number(maxDecodedMb) > 0 ? Number(maxDecodedMb) : DEFAULT_MAX_DECODED / 1048576) * 1048576;
  cache = { input, max, result };
}

function getAnalysis(input, maxDecodedMb) {
  const max = (Number(maxDecodedMb) > 0 ? Number(maxDecodedMb) : DEFAULT_MAX_DECODED / 1048576) * 1048576;
  if (cache.input === input && cache.max === max && cache.result) return cache.result;
  let bytes;
  if (input instanceof Uint8Array) bytes = input;
  else {
    try { bytes = toBytes(input); } catch (e) { return `Error: could not decode the input bytes (${e.message}).`; }
  }
  if (!bytes || !bytes.length) return 'Error: no input. Give a pcap, pcapng or snoop capture as hex, base64 or a base64 data URL.';
  let wrapper = '';
  if (!detectFormat(bytes) && wrapperOf(bytes)) {
    const u = unwrapCapture(bytes, max);
    if (u.error) return `Error: ${u.error}.`;
    bytes = u.bytes; wrapper = u.wrapper;
    if (!detectFormat(bytes)) return `Error: the ${wrapper}-compressed input decompressed to ${bytes.length} bytes that are not a packet capture (first bytes ${bytesToHex(bytes.subarray(0, 8))}).`;
  }
  if (!detectFormat(bytes)) {
    const head = bytesToHex(bytes.subarray(0, 8));
    return `Error: input is not a packet capture (first bytes ${head}); expected pcap (a1b2c3d4 / d4c3b2a1 / a1b23c4d / 4d3cb2a1 / a1b2cd34), pcapng (0a0d0d0a) or snoop ("snoop").`;
  }
  let result;
  try { result = analyzePcap(bytes, { maxDecoded: max }); } catch (e) { return `Error: capture analysis failed: ${e.message}`; }
  if (wrapper) { result.capture.wrapper = wrapper; result.warnings.unshift(`Input was ${wrapper}-compressed; decompressed to ${bytes.length} bytes before analysis.`); }
  cache = { input, max, result };
  return result;
}

// --- formatting helpers -------------------------------------------------------
const iso = (ts) => (ts === null || ts === undefined || !isFinite(ts) ? '-' : new Date(ts * 1000).toISOString());
function hb(n) {
  if (n < 1024) return `${n} B`;
  if (n < 1048576) return `${(n / 1024).toFixed(1)} KiB`;
  if (n < 1073741824) return `${(n / 1048576).toFixed(1)} MiB`;
  return `${(n / 1073741824).toFixed(2)} GiB`;
}
function table(headers, rows) {
  const w = headers.map((h) => h.length);
  for (const r of rows) for (let i = 0; i < headers.length; i++) { const l = String(r[i] === undefined ? '' : r[i]).length; if (l > w[i]) w[i] = l; }
  const line = (r) => trimEndWhitespace(r.map((c, i) => String(c === undefined ? '' : c).padEnd(w[i])).join('  '));
  return [line(headers), w.map((x) => '-'.repeat(x)).join('  '), ...rows.map(line)].join('\n');
}
function title(t) { return `${t}\n${'='.repeat(Math.max(60, t.length))}`; }
function section(t) { return `\n${t}\n${'-'.repeat(t.length)}`; }
function warningsBlock(R) { return R.warnings.length ? `${section(`Warnings (${R.warnings.length})`)}\n${R.warnings.map((w) => `- ${w}`).join('\n')}` : ''; }
function err(r) { return typeof r === 'string' ? r : null; }
function dataUrl(bytes, type) { return `data:${type || 'application/octet-stream'};base64,${bytesToBase64(bytes)}`; }
function rel(R, ts) { return R.capture.firstTs !== null && ts !== null && ts !== undefined && ts >= R.capture.firstTs ? (ts - R.capture.firstTs).toFixed(6) : '-'; }

// --- pcap_summary ----------------------------------------------------------
function pcapSummaryImpl(input, pcapMaxDecoded) {
  const R = getAnalysis(input, pcapMaxDecoded); if (err(R)) return R;
  const c = R.capture;
  const L = [title('Packet Capture Summary')];
  L.push(`Format:          ${c.format} ${c.version || ''} (${c.variant})${c.wrapper ? `, ${c.wrapper}-compressed file` : ''}`);
  if (c.sections > 1) L.push(`Sections:        ${c.sections}`);
  if (c.application) L.push(`Capture app:     ${c.application}`);
  if (c.os) L.push(`Capture OS:      ${c.os}`);
  if (c.hardware) L.push(`Hardware:        ${c.hardware}`);
  L.push(`File size:       ${hb(c.fileSize)} (${c.fileSize} bytes)`);
  L.push(`Packets:         ${c.packets}`);
  L.push(`Bytes on wire:   ${hb(c.bytes)} (${c.bytes} bytes)`);
  L.push(`First packet:    ${iso(c.firstTs)}`);
  L.push(`Last packet:     ${iso(c.lastTs)}`);
  L.push(`Duration:        ${c.duration.toFixed(6)} s`);
  if (c.duration > 0) L.push(`Average rate:    ${(c.packets / c.duration).toFixed(1)} packets/s, ${hb(Math.round(c.bytes / c.duration))}/s`);
  L.push(`Analysis time:   ${c.totalMs} ms`);
  L.push(section('Interfaces'));
  L.push(table(['ID', 'Link type', 'Snaplen', 'Timestamps', 'Name'], c.interfaces.map((i) => [i.id, `${i.linkName} (${i.linktype})`, i.snaplen, i.tsResolution, [i.name, i.description].filter(Boolean).join(' - ')])));
  if (c.comments.length) { L.push(section('Comments')); for (const x of c.comments) L.push(`${x.where}: ${x.text}`); }
  if (c.decryptionSecrets.length) { L.push(section('Embedded decryption secrets (contents not shown)')); for (const s of c.decryptionSecrets) L.push(`${s.type}: ${s.length} bytes at offset ${s.offset}`); }
  if (c.nameResolutionRecords) L.push(`\nName resolution records: ${c.nameResolutionRecords}`);
  L.push(section('Protocol hierarchy (packets / bytes)'));
  const walk = (nodes, depth) => { for (const n of nodes) { L.push(`${'  '.repeat(depth)}${n.name.padEnd(Math.max(1, 28 - depth * 2))} ${String(n.packets).padStart(8)}  ${String(n.bytes).padStart(12)}  ${(100 * n.packets / Math.max(1, c.packets)).toFixed(2).padStart(6)}%`); walk(n.children, depth + 1); } };
  walk(R.hierarchy, 0);
  if (R.tunnels.length) { L.push(section('Tunnels (decoded one level deep)')); for (const t of R.tunnels) L.push(`${t.type}: ${t.packets} packets`); }
  L.push(section(`Top talkers (endpoints by bytes, ${R.endpoints.length})`));
  L.push(table(['Address', 'Packets', 'Bytes', 'Tx pkts', 'Tx bytes', 'Rx pkts', 'Rx bytes', 'Scope'], R.endpoints.map((e) => [e.address, e.packets, e.bytes, e.txPackets, e.txBytes, e.rxPackets, e.rxBytes, e.private ? 'private/special' : 'public'])));
  L.push(section(`IP conversations (${R.conversations.ip.length})`));
  L.push(table(['Address A', 'Address B', 'Packets', 'Bytes', 'Pkts A->B', 'Bytes A->B', 'Pkts B->A', 'Bytes B->A', 'Rel start', 'Duration'], R.conversations.ip.map((x) => [x.a, x.b, x.packets, x.bytes, x.packetsAB, x.bytesAB, x.packetsBA, x.bytesBA, rel(R, x.start), x.duration.toFixed(4)])));
  if (R.conversations.tcp.length) {
    L.push(section(`TCP conversations (${R.conversations.tcp.length})`));
    L.push(table(['Stream', 'Client', 'Server', 'Packets', 'Bytes', 'Pkts C->S', 'Bytes C->S', 'Pkts S->C', 'Bytes S->C', 'Rel start', 'Duration', 'Protocol'], R.conversations.tcp.map((x) => [x.stream, x.a, x.b, x.packets, x.bytes, x.packetsAB, x.bytesAB, x.packetsBA, x.bytesBA, rel(R, x.start), x.duration.toFixed(4), x.app || ''])));
  }
  if (R.conversations.udp.length) {
    L.push(section(`UDP conversations (${R.conversations.udp.length})`));
    L.push(table(['Flow', 'Client', 'Server', 'Packets', 'Bytes', 'Pkts C->S', 'Bytes C->S', 'Pkts S->C', 'Bytes S->C', 'Rel start', 'Duration', 'Protocol'], R.conversations.udp.map((x) => [x.flow, x.a, x.b, x.packets, x.bytes, x.packetsAB, x.bytesAB, x.packetsBA, x.bytesBA, rel(R, x.start), x.duration.toFixed(4), x.app || ''])));
  }
  if (R.conversations.eth.length) {
    L.push(section(`Ethernet conversations (${R.conversations.eth.length})`));
    L.push(table(['Address A', 'Address B', 'Packets', 'Bytes', 'Pkts A->B', 'Pkts B->A'], R.conversations.eth.map((x) => [x.a, x.b, x.packets, x.bytes, x.packetsAB, x.packetsBA])));
  }
  L.push(section(`Server ports (${R.ports.length})`));
  L.push(table(['Proto', 'Port', 'Packets', 'Bytes'], R.ports.map((p) => [p.proto, p.port, p.packets, p.bytes])));
  servicesBlock(R, L);
  L.push(section('Other views'));
  L.push(`DNS messages: ${R.dns.length}, HTTP transactions: ${R.http.length}, TLS sessions: ${R.tls.length}, QUIC flows: ${R.quic.length}, files: ${R.files.length}, findings: ${R.findings.length}`);
  const w = warningsBlock(R); if (w) L.push(w);
  return L.join('\n');
}

function servicesBlock(R, L) {
  if (R.ssh.length) {
    L.push(section(`SSH (${R.ssh.length})`));
    for (const s of R.ssh) {
      L.push(`stream ${s.stream} ${s.client} -> ${s.server}`);
      const ci = s.clientInfo, si = s.serverInfo;
      if (ci.banner) L.push(`  client banner: ${ci.banner}`);
      if (si.banner) L.push(`  server banner: ${si.banner}`);
      if (ci.hassh) L.push(`  HASSH:        ${ci.hassh}  (${ci.hasshAlgorithms})`);
      if (si.hasshServer) L.push(`  HASSHServer:  ${si.hasshServer}  (${si.hasshServerAlgorithms})`);
      if (si.kexinit) L.push(`  server host key algorithms: ${si.kexinit.hostKey}`);
    }
  }
  if (R.dhcp.length) {
    L.push(section(`DHCP (${R.dhcp.length})`));
    L.push(table(['Frame', 'Type', 'Client MAC', 'Your IP', 'Hostname', 'Vendor class', 'Requested', 'Param list (fingerprint)'], R.dhcp.map((d) => [d.frame, d.type || '', d.chaddr, d.yiaddr !== '0.0.0.0' ? d.yiaddr : '', d.hostname || '', d.vendorClass || '', d.requestedIp || '', d.paramList || ''])));
  }
  if (R.smb.length) {
    L.push(section(`SMB (${R.smb.length} sessions)`));
    for (const s of R.smb) {
      L.push(`stream ${s.stream} ${s.client} -> ${s.server}  ${[...s.versions].join(', ')}`);
      if (s.dialects.size) L.push(`  dialects: ${[...s.dialects].join(', ')}`);
      if (s.auth.size) L.push(`  authentication mechanisms: ${[...s.auth].join(', ')}`);
      if (s.trees.size) L.push(`  tree connects: ${[...s.trees].join(', ')}`);
      if (s.pipes.size) L.push(`  named pipes: ${[...s.pipes].join(', ')}`);
      if (s.files.size) L.push(`  files: ${[...s.files].join(', ')}`);
      if (s.encrypted) L.push(`  encrypted messages: ${s.encrypted}`);
      for (const e of s.events) L.push(`  frame ${e.frame} ${e.dir ? 'S->C' : 'C->S'} ${e.cmd}${e.response ? ' response' : ''}${e.status ? ` ${e.status}` : ''}${e.detail ? `  ${e.detail}` : ''}`);
    }
  }
  if (R.kerberos.length) {
    L.push(section(`Kerberos (${R.kerberos.length})`));
    L.push(table(['Frame', 'Message', 'Realm', 'Service', 'Requested etypes', 'Ticket etype', 'Reply etype', 'Pre-auth types', 'Error'], R.kerberos.map((k) => [k.frame, k.type, k.realm || '', k.sname || '', (k.etypes || []).map(etypeName).join(','), k.ticketEtype !== undefined && k.ticketEtype !== null ? etypeName(k.ticketEtype) : '', k.encPartEtype !== undefined && k.encPartEtype !== null ? etypeName(k.encPartEtype) : '', (k.padata || []).join(','), k.error || ''])));
  }
  if (R.ldap.length) {
    L.push(section(`LDAP (${R.ldap.length})`));
    for (const l of R.ldap) L.push(`frame ${l.frame} ${l.dir ? 'S->C' : 'C->S'} ${l.op}${l.messageId !== undefined ? ` #${l.messageId}` : ''}${l.authMethod ? ` authentication: ${l.authMethod}` : ''}${l.result ? ` result=${l.result}` : ''}${l.base !== undefined ? ` base="${l.base}" scope=${l.scope}` : ''}${l.attributes && l.attributes.length ? ` attrs=${l.attributes.join(',')}` : ''}${l.object ? ` object="${l.object}"` : ''}${l.request ? ` request=${l.request}` : ''}`);
  }
  if (R.ftp.length) {
    L.push(section(`FTP (${R.ftp.length})`));
    for (const f of R.ftp) { L.push(`stream ${f.stream} ${f.client} -> ${f.server}${f.tls ? ' (AUTH TLS)' : ''}`); for (const c of f.commands) L.push(`  frame ${c.frame} > ${c.text}`); }
  }
  for (const [name, list] of [['SMTP', R.smtp], ['POP3', R.pop3], ['IMAP', R.imap]]) {
    if (!list.length) continue;
    L.push(section(`${name} (${list.length})`));
    for (const s of list) {
      L.push(`stream ${s.stream} ${s.client} -> ${s.server}${s.starttls || s.stls ? ' (STARTTLS)' : ''}`);
      for (const c of s.commands) L.push(`  frame ${c.frame} > ${c.text}`);
      for (const m of s.mails || []) L.push(`  mail at frame ${m.frame}: from "${m.from}" to "${m.to}" subject "${m.subject}" (${m.size} bytes)`);
    }
  }
  if (R.telnet.length) { L.push(section(`Telnet (${R.telnet.length})`)); for (const t of R.telnet) L.push(`stream ${t.stream} ${t.client} -> ${t.server} option negotiations ${t.options}${t.loginPrompt ? ', login prompt seen' : ''}`); }
  if (R.snmp.length) { L.push(section(`SNMP (${R.snmp.length})`)); for (const s of R.snmp) L.push(`frame ${s.frame} ${s.src} -> ${ep(s.dst, s.dport)} ${s.version} ${s.pdu || ''}`); }
  if (R.ntp.length) { const m = {}; for (const n of R.ntp) { const k = `v${n.version} ${n.mode} stratum ${n.stratum}`; m[k] = (m[k] || 0) + 1; } L.push(section(`NTP (${R.ntp.length})`)); for (const [k, v] of Object.entries(m)) L.push(`${k}: ${v}`); }
  if (R.sip.length) { L.push(section(`SIP (${R.sip.length})`)); for (const s of R.sip) L.push(`frame ${s.frame} ${s.src} -> ${s.dst} ${s.method ? `${s.method} ${s.uri}` : `${s.status} ${s.reason}`}${s.callId ? ` Call-ID ${s.callId}` : ''}${s.userAgent ? ` UA "${s.userAgent}"` : ''}`); }
  if (R.ics.length) { L.push(section(`Industrial protocols (${R.ics.length})`)); for (const x of R.ics) L.push(`frame ${x.frame} ${x.proto} ${x.client || x.src || ''} -> ${x.server || x.dst || ''} ${x.functions ? Object.entries(x.functions).map(([k, v]) => `${k} x${v}`).join(', ') : x.function !== undefined ? `function ${x.function}` : ''}`); }
  if (R.tftp && R.tftp.length) { L.push(section(`TFTP (${R.tftp.length})`)); for (const t of R.tftp) L.push(`frame ${t.frame} ${t.src} ${t.op} "${t.file}" mode ${t.mode}${t.blocks !== undefined ? `, ${t.blocks} data blocks, ${t.bytes} bytes` : ''}${t.error ? `, error "${t.error}"` : ''}`); }
  if (R.http2.length) { L.push(section(`HTTP/2 cleartext (${R.http2.length})`)); for (const h of R.http2) L.push(`stream ${h.stream} ${h.client} -> ${h.server}: ${h.streams} HTTP/2 streams, ${h.dataBytes} DATA bytes; ${Object.entries(h.frames).map(([k, v]) => `${k} x${v}`).join(', ')}`); }
  if (R.wifi.aps.length || R.wifi.clients.length || R.wifi.eapol.length) {
    L.push(section('IEEE 802.11'));
    if (R.wifi.aps.length) L.push(table(['BSSID', 'SSID', 'Channel', 'Security', 'Beacons', 'Probe resp', 'Clients'], R.wifi.aps.map((a) => [a.bssid, a.hidden && !a.ssid ? '<hidden>' : a.ssid, a.channel || '', a.security, a.beacons, a.probeResponses, a.clients.length])));
    if (R.wifi.clients.length) { L.push(''); L.push(table(['Client', 'Frames', 'Associated BSSIDs', 'Probed SSIDs'], R.wifi.clients.map((c) => [c.mac, c.frames, c.bssids.join(' '), c.probes.join(', ')]))); }
    for (const e of R.wifi.eapol) L.push(`EAPOL ${e.ap} <-> ${e.client}: key messages ${e.messages.map((m) => `M${m.msg}@${m.frame}`).join(' ')}${e.handshake.length === 4 ? ' (complete 4-way handshake)' : ''}${e.eap ? `, ${e.eap} EAP packets` : ''}`);
  }
  if (R.usb.transfers) {
    L.push(section(`USB (${R.usb.transfers} URBs)`));
    L.push(table(['Bus.Dev', 'VID:PID', 'Interfaces (class/protocol)', 'Transfers', 'Endpoints'], R.usb.devices.map((d) => [`${d.bus}.${d.device}`, d.vendorId ? `${d.vendorId}:${d.productId}` : '', (d.interfaces || []).map((i) => `${i.cls}/${i.protocol}`).join(' '), Object.entries(d.transfers).map(([k, v]) => `${k} ${v}`).join(', '), d.endpoints.join('; ')])));
    for (const h of R.usb.hid) L.push(`HID candidate ${h.id}: ${h.kind}, ${h.reports} reports`);
  }
  if (R.bluetooth) { L.push(section('Bluetooth HCI')); for (const [k, v] of Object.entries(R.bluetooth)) L.push(`${k}: ${v}`); }
  if (R.sctp.length) { L.push(section(`SCTP associations (${R.sctp.length})`)); for (const a of R.sctp) L.push(`${a.a} <-> ${a.b}: ${a.packets} packets; ${Object.entries(a.chunks).map(([k, v]) => `${k} x${v}`).join(', ')}`); }
  if (R.arp.length) {
    const req = R.arp.filter((a) => a.op === 'request').length, rep = R.arp.filter((a) => a.op === 'reply').length, gr = R.arp.filter((a) => a.gratuitous).length;
    L.push(section(`ARP (${R.arp.length})`));
    L.push(`requests ${req}, replies ${rep}, gratuitous ${gr}`);
    const map = new Map(); for (const a of R.arp) if (a.op === 'reply' || a.gratuitous) { const k = `${a.senderIp} is at ${a.senderMac}`; if (!map.has(k)) map.set(k, a.frame); }
    for (const [k, f] of map) L.push(`  ${k} (first frame ${f})`);
  }
  if (R.icmp.length) {
    const m = {}; for (const i of R.icmp) { const k = `ICMPv${i.ver === 6 ? 6 : 4} type ${i.type} code ${i.code}${i.echo ? ` (echo ${i.echo})` : ''}`; m[k] = (m[k] || 0) + 1; }
    L.push(section(`ICMP (${R.icmp.length})`)); for (const [k, v] of Object.entries(m)) L.push(`${k}: ${v}`);
  }
}

// --- pcap_dns ------------------------------------------------------------------
function pcapDnsImpl(input, pcapMaxDecoded) {
  const R = getAnalysis(input, pcapMaxDecoded); if (err(R)) return R;
  const L = [title(`DNS / mDNS / LLMNR / NBNS (${R.dns.length} messages)`)];
  for (const m of R.dns) {
    const q = m.questions.map((x) => `${x.typeName} ${x.name}`).join('; ');
    if (m.malformed && m.reason) L.push(`frame ${m.frame}  MALFORMED: ${m.reason}`);
    L.push(`frame ${m.frame}  ${rel(R, m.ts)}  ${ep(m.src, m.sport)} -> ${ep(m.dst, m.dport)}  ${m.proto}/${m.transport}  ${m.qr ? 'response' : 'query'} id 0x${m.id.toString(16).padStart(4, '0')}${m.qr ? ` ${({ 0: 'NOERROR', 1: 'FORMERR', 2: 'SERVFAIL', 3: 'NXDOMAIN', 4: 'NOTIMP', 5: 'REFUSED' })[m.rcode] || `rcode ${m.rcode}`}` : ''}${m.tc ? ' TRUNCATED' : ''}${m.malformed ? ' MALFORMED' : ''}`);
    if (q) L.push(`    Q: ${q}`);
    for (const a of m.answers) L.push(`    A: ${a.name} ${a.typeName} TTL ${a.ttl} ${a.data}`);
    if (m.authority || m.additional) L.push(`    authority ${m.authority}, additional ${m.additional}`);
  }
  const names = new Map();
  for (const m of R.dns) for (const q of m.questions) if (!m.qr) { const k = `${q.typeName} ${q.name}`; names.set(k, (names.get(k) || 0) + 1); }
  L.push(section(`Distinct queried names (${names.size})`));
  for (const [k, v] of [...names].sort((a, b) => b[1] - a[1])) L.push(`${String(v).padStart(6)}  ${k}`);
  const resolved = new Map();
  for (const m of R.dns) if (m.qr) for (const a of m.answers) if (a.type === 1 || a.type === 28 || a.type === 5) { const k = `${a.name} -> ${a.data}`; if (!resolved.has(k)) resolved.set(k, m.frame); }
  L.push(section(`Resolutions (${resolved.size})`));
  for (const [k, f] of resolved) L.push(`${k}  (frame ${f})`);
  const t = DNS_TUNNEL_THRESHOLDS;
  const dnsF = R.findings.filter((f) => f.id === 'dns_tunnel');
  L.push(section('Tunnelling indicators'));
  void t;
  L.push(`Heuristic: ${FINDING_HEURISTICS.dnsTunnel}.`);
  if (!dnsF.length) L.push('None met.');
  for (const f of dnsF) L.push(`${f.title}: ${f.evidence} (frames ${f.frames.join(', ')})`);
  return L.join('\n');
}

// --- pcap_http -------------------------------------------------------------------
function pcapHttpImpl(input, pcapObject, pcapMaxDecoded) {
  const R = getAnalysis(input, pcapMaxDecoded); if (err(R)) return R;
  const objIdx = pcapObject === '' || pcapObject === undefined || pcapObject === null ? -1 : Number(pcapObject);
  if (objIdx >= 0) return objectDataUrl(R, objIdx, false);
  const L = [title(`HTTP (${R.http.length} transactions, ${R.http2.length} HTTP/2 cleartext streams)`)];
  const filesByHttp = new Map();
  for (const f of R.files) if (f.httpIndex !== undefined) { if (!filesByHttp.has(f.httpIndex)) filesByHttp.set(f.httpIndex, []); filesByHttp.get(f.httpIndex).push(f); }
  R.http.forEach((t, i) => {
    L.push(`\n[${i}] stream ${t.stream}  ${t.client} -> ${t.server}`);
    if (t.req) {
      L.push(`  > frame ${t.req.frame}  ${t.req.method} ${t.req.uri} ${t.req.version}`);
      for (const [k, v] of t.req.headers) L.push(`    ${k}: ${isSensitiveHeader(k) ? maskHeaderValue(v) : v}`);
      if (t.req.body && t.req.body.length) L.push(`    [request body ${t.req.body.length} bytes]`);
    } else L.push('  > (request not captured)');
    if (t.res) {
      L.push(`  < frame ${t.res.frame}  HTTP/${t.res.version} ${t.res.status} ${t.res.reason}`);
      for (const [k, v] of t.res.headers) L.push(`    ${k}: ${isSensitiveHeader(k) ? maskHeaderValue(v) : v}`);
      L.push(`    [body ${t.res.rawBody.length} bytes on the wire${t.res.chunked ? ', chunked' : ''}${t.res.encoding ? (t.res.decodeError ? `, ${t.res.encoding} not decoded` : `, ${t.res.encoding} -> ${t.res.body.length} bytes decoded`) : ''}${t.res.truncated ? ', TRUNCATED' : ''}]`);
      if (t.res.decodeError) L.push(`    decode: ${t.res.decodeError}`);
    } else L.push('  < (no response captured)');
    for (const f of filesByHttp.get(i) || []) L.push(`    object #${f.index}: ${f.name}  ${f.size} bytes${f.complete === false ? ` [PARTIAL${f.expectedSize ? `, ${f.size} of ${f.expectedSize}` : ''}]` : ''}  ${f.type}  sha256 ${f.sha256}${f.sensitive ? '  [authentication fields masked]' : ''}`);
  });
  for (const h of R.http2) L.push(`\nHTTP/2 stream ${h.stream} ${h.client} -> ${h.server}: ${h.streams} streams, ${h.dataBytes} DATA bytes; ${Object.entries(h.frames).map(([k, v]) => `${k} x${v}`).join(', ')}`);
  L.push(section('Notes'));
  L.push('Values of sensitive headers (authorization, cookies, API keys, tokens), URL user info and sensitive query or form parameters are masked as ****. Set the object index parameter to return a carved object as a data URL.');
  const w = warningsBlock(R); if (w) L.push(w);
  return L.join('\n');
}

function objectDataUrl(R, i, unredacted) {
  const f = R.files[i];
  if (!f) return R.files.length ? `Error: object ${i} does not exist; the capture has ${R.files.length} carved object(s) (indexes 0 to ${R.files.length - 1}).` : 'Error: no objects were carved from this capture.';
  const type = (f.contentType || '').split(';')[0].trim() || 'application/octet-stream';
  if (!unredacted && f.sensitive) return dataUrl(redactBytesAsText(f.data).bytes, `${type};redacted=1`);
  return dataUrl(f.data, type);
}

// --- pcap_tls ----------------------------------------------------------------------
function pcapTlsImpl(input, pcapMaxDecoded) {
  const R = getAnalysis(input, pcapMaxDecoded); if (err(R)) return R;
  const L = [title(`TLS (${R.tls.length} sessions) and QUIC (${R.quic.length} flows)`)];
  for (const t of R.tls) {
    L.push(`\nstream ${t.stream}  ${t.client} -> ${t.server}  (frame ${t.frame})`);
    if (t.sni !== undefined) L.push(`  SNI:              ${t.sni || '(none)'}`);
    if (t.alpn && t.alpn.length) L.push(`  ALPN offered:     ${t.alpn.join(', ')}`);
    if (t.offeredVersion) L.push(`  Client max ver:   ${t.offeredVersion}`);
    if (t.version) L.push(`  Negotiated:       ${t.version}, ${t.cipher}${t.selectedAlpn ? `, ALPN ${t.selectedAlpn}` : ''}`);
    if (t.ja3) L.push(`  JA3:              ${t.ja3}\n  JA3 string:       ${t.ja3Full}`);
    if (t.ja4) L.push(`  JA4:              ${t.ja4}`);
    if (t.ja3s) L.push(`  JA3S:             ${t.ja3s}\n  JA3S string:      ${t.ja3sFull}`);
    if (t.ja4s) L.push(`  JA4S:             ${t.ja4s}`);
    if (t.error) L.push(`  fingerprint error: ${t.error}`);
    if (t.certificateNote) L.push(`  ${t.certificateNote}`);
    for (const [i, c] of (t.certificates || []).entries()) {
      L.push(`  certificate ${i}: ${c.subject}`);
      L.push(`    issuer:   ${c.issuer}${c.selfSigned ? '  (self-signed)' : ''}`);
      L.push(`    valid:    ${c.notBefore} to ${c.notAfter}`);
      L.push(`    serial:   ${c.serial}`);
      L.push(`    key:      ${c.keyAlgorithm}${c.keyBits ? ` ${c.keyBits} bits` : ''}, signature ${c.signatureAlgorithm}`);
      if (c.san && c.san.length) L.push(`    SAN:      ${c.san.join(', ')}`);
      L.push(`    SHA-1:    ${c.sha1}\n    SHA-256:  ${c.sha256}`);
      if (c.error) L.push(`    ${c.error}`);
    }
    const alerts = [...(t.clientAlerts || []).map((a) => ['client', a]), ...(t.serverAlerts || []).map((a) => ['server', a])];
    for (const [who, a] of alerts) L.push(`  alert from ${who}: ${a.encrypted ? 'encrypted' : `level ${a.level} description ${a.desc}`}`);
    L.push(`  application data: client ${t.clientAppData || 0} bytes, server ${t.serverAppData || 0} bytes`);
    for (const w of t.warnings || []) L.push(`  warning: ${w}`);
  }
  for (const q of R.quic) {
    L.push(`\nQUIC flow ${q.flow}  ${q.client} -> ${q.server}  (frame ${q.frame}, ${q.packets} packets, ${q.versions.join(', ')})`);
    L.push(`  packet types (client): ${Object.entries(q.packetTypes).map(([k, v]) => `${k} x${v}`).join(', ')}`);
    if (q.sni !== undefined) L.push(`  SNI:   ${q.sni || '(none)'}`);
    if (q.alpn && q.alpn.length) L.push(`  ALPN:  ${q.alpn.join(', ')}`);
    if (q.ja4) L.push(`  JA4:   ${q.ja4}`);
    if (q.ja3) L.push(`  JA3:   ${q.ja3}`);
    if (q.error) L.push(`  ${q.error}`);
    if (q.note) L.push(`  ${q.note}`);
  }
  return L.join('\n');
}

// --- pcap_streams / pcap_follow_stream ---------------------------------------------
function pcapStreamsImpl(input, pcapMaxDecoded) {
  const R = getAnalysis(input, pcapMaxDecoded); if (err(R)) return R;
  const L = [title(`TCP streams (${R.streams.length}) and UDP flows (${R.udpFlows.length})`)];
  L.push(table(['Stream', 'Client', 'Server', 'Protocol', 'Packets', 'C->S bytes (unique)', 'S->C bytes (unique)', 'Rel start', 'Duration', 'Frames', 'Handshake', 'Close', 'Retrans', 'Gaps (bytes)', 'Conflicts'],
    R.streams.map((s) => [s.index, s.client, s.server, s.app || '', s.packets, s.uniqueBytes[0], s.uniqueBytes[1], rel(R, s.start), s.duration.toFixed(3), `${s.firstFrame}-${s.lastFrame}`, s.handshake ? 'yes' : 'no', s.closed, s.retransmissions, s.gaps ? `${s.gaps} (${s.missingBytes})` : '0', s.conflicts])));
  if (R.udpFlows.length) {
    L.push('');
    L.push(table(['Flow', 'Client', 'Server', 'Protocol', 'Packets', 'C->S bytes', 'S->C bytes', 'Rel start', 'Duration'], R.udpFlows.map((s) => [`udp:${s.index}`, s.client, s.server, s.app || '', s.packets, s.payloadBytes[0], s.payloadBytes[1], rel(R, s.start), s.duration.toFixed(3)])));
  }
  L.push('\nFollow a stream with the follow-stream operation: stream index (e.g. 3) or udp:N for a UDP flow.');
  return L.join('\n');
}

function printable(b) {
  let s = '';
  for (let i = 0; i < b.length; i++) { const c = b[i]; s += (c >= 0x20 && c < 0x7f) || c === 10 || c === 13 || c === 9 ? String.fromCharCode(c) : '.'; }
  return s;
}
function hexdump(b, base, indent) {
  const out = [];
  for (let o = 0; o < b.length; o += 16) {
    const row = b.subarray(o, o + 16);
    let h = ''; for (let i = 0; i < 16; i++) h += i < row.length ? row[i].toString(16).padStart(2, '0') + (i === 7 ? '  ' : ' ') : (i === 7 ? '    ' : '   ');
    let a = ''; for (const c of row) a += c >= 0x20 && c < 0x7f ? String.fromCharCode(c) : '.';
    out.push(`${indent}${(base + o).toString(16).padStart(8, '0')}  ${h} ${a}`);
  }
  return out.join('\n');
}

// Chunks of a stream/flow with authentication material replaced by **** (unless unredacted).
function followChunks(st, isUdp, unredacted) {
  if (unredacted) return st.chunks;
  if (isUdp) {
    const ports = [st.sport, st.cport];
    return st.chunks.map((c) => ({ ...c, data: maskChunk(c.data, 0, datagramRanges(c.data, ports)) }));
  }
  const ranges = streamRanges(st, (d) => dirData(st, d));
  return st.chunks.map((c) => (c.gap ? c : { ...c, data: maskChunk(c.data, c.offset, ranges[c.dir]) }));
}

function pcapFollowStreamImpl(input, pcapStream, pcapFollowFormat, pcapFollowDirection, pcapUnredacted, pcapMaxDecoded) {
  const R = getAnalysis(input, pcapMaxDecoded); if (err(R)) return R;
  const spec = String(pcapStream === undefined || pcapStream === null || pcapStream === '' ? '0' : pcapStream).trim().toLowerCase();
  const m = spec.match(/^(?:(tcp|udp):)?(\d+)$/);
  if (!m) return `Error: stream "${pcapStream}" not understood; use a TCP stream index like 3, or udp:N for a UDP flow.`;
  const isUdp = m[1] === 'udp';
  const idx = +m[2];
  const list = isUdp ? R._tracker.udp : R._tracker.tcp;
  const st = list[idx];
  if (!st) return list.length ? `Error: ${isUdp ? 'UDP flow' : 'TCP stream'} ${idx} does not exist (capture has ${list.length}, indexes 0 to ${list.length - 1}).` : `Error: the capture has no ${isUdp ? 'UDP flows' : 'TCP streams'}.`;
  const unredacted = pcapUnredacted === true || pcapUnredacted === 'true';
  const fmt = (pcapFollowFormat || 'ascii').toLowerCase();
  const dirSel = (pcapFollowDirection || 'both').toLowerCase();
  const want = (d) => dirSel === 'both' || (dirSel === 'client' && d === 0) || (dirSel === 'server' && d === 1);
  const chunks = followChunks(st, isUdp, unredacted).filter((c) => want(c.dir));
  const uniq = st.dirs ? [st.dirs[0].total, st.dirs[1].total] : st.bytes;
  const gaps = (st.gaps || []).filter((g) => want(g.dir));
  const head = `Follow ${isUdp ? 'UDP flow' : 'TCP stream'} ${idx}: client ${ep(st.cip, st.cport)} -> server ${ep(st.sip, st.sport)}, ${uniq[0]} bytes C->S, ${uniq[1]} bytes S->C (unique, retransmissions excluded)${gaps.length ? `, ${gaps.length} gap(s) with ${gaps.reduce((n, g) => n + g.bytes, 0)} missing byte(s)` : ''}${unredacted ? ', UNREDACTED (shown as captured)' : ', authentication values replaced by ****'}`;
  if (fmt === 'raw' || fmt === 'dataurl') {
    // gaps are filled with 00 bytes and stated (as a trailing comment line, or as a media type parameter)
    let total = 0; for (const c of chunks) total += c.gap ? c.gap : c.data.length;
    const out = new Uint8Array(total); let o = 0;
    const gapList = [];
    for (const c of chunks) { if (c.gap) { gapList.push(`${o}+${c.gap}`); o += c.gap; } else { out.set(c.data, o); o += c.data.length; } }
    if (fmt === 'raw') return bytesToHex(out) + (gapList.length ? `\n# ${gapList.length} gap(s) not captured, filled with 00 at offset+length: ${gapList.join(', ')}` : '');
    return dataUrl(out, `application/octet-stream${unredacted ? '' : ';redacted=1'}${gapList.length ? `;gaps=${gapList.join('_')}` : ''}`);
  }
  const L = [head, '='.repeat(Math.min(100, head.length))];
  if (fmt === 'hex') {
    const offs = [0, 0];
    for (const c of chunks) {
      if (c.gap) { L.push(`[${c.gap} bytes missing in capture]`); continue; }
      L.push(hexdump(c.data, offs[c.dir], c.dir ? '    ' : ''));
      offs[c.dir] += c.data.length;
    }
  } else if (fmt === 'markers') {
    for (const c of chunks) {
      if (c.gap) { L.push(`[${c.gap} bytes missing in capture]`); continue; }
      L.push(`>>> ${c.dir ? 'SERVER -> CLIENT' : 'CLIENT -> SERVER'} frame ${c.frame}, ${c.data.length} bytes`);
      L.push(printable(c.data));
    }
  } else {
    let t = '';
    for (const c of chunks) t += c.gap ? `[${c.gap} bytes missing in capture]` : printable(c.data);
    L.push(t);
  }
  return L.join('\n');
}

// --- pcap_files --------------------------------------------------------------------
function pcapFilesImpl(input, pcapObject, pcapUnredacted, pcapMaxDecoded) {
  const R = getAnalysis(input, pcapMaxDecoded); if (err(R)) return R;
  const objIdx = pcapObject === '' || pcapObject === undefined || pcapObject === null ? -1 : Number(pcapObject);
  if (objIdx >= 0) return objectDataUrl(R, objIdx, pcapUnredacted === true || pcapUnredacted === 'true');
  const L = [title(`Carved objects (${R.files.length})`)];
  for (const f of R.files) {
    L.push(`\n#${f.index}  ${f.source}  ${f.name}${f.complete === false ? '  [PARTIAL]' : ''}${f.sensitive ? '  [contains authentication fields, masked in output]' : ''}`);
    L.push(`  size:     ${f.size} bytes (${f.complete === false ? `partial${f.expectedSize ? `: ${f.size} of ${f.expectedSize} bytes` : ', end not captured'}` : f.complete === true ? 'complete' : 'completeness unknown'})`);
    L.push(`  type:     ${f.type || 'unknown'}${f.contentType ? `  (declared ${f.contentType})` : ''}`);
    L.push(`  frame:    ${f.frame}${f.stream !== undefined ? `, stream ${f.stream}` : ''}`);
    if (f.url) L.push(`  url:      ${f.url}`);
    if (f.path) L.push(`  path:     ${f.path}`);
    if (f.note) L.push(`  note:     ${f.note}`);
    L.push(`  MD5:      ${f.md5}\n  SHA-1:    ${f.sha1}\n  SHA-256:  ${f.sha256}`);
  }
  if (!R.files.length) L.push('No objects found in HTTP, HTTP/2, FTP-DATA, SMB2, TFTP, SMTP or POP3 traffic.');
  else L.push('\nSet the object index parameter to return an object as a data URL (objects with authentication fields are returned with those values masked unless show unredacted is set).');
  return L.join('\n');
}

// --- pcap_findings -----------------------------------------------------------------
function pcapFindingsImpl(input, pcapMaxDecoded) {
  const R = getAnalysis(input, pcapMaxDecoded); if (err(R)) return R;
  const order = { medium: 0, low: 1, info: 2 };
  const F = R.findings.slice().sort((a, b) => order[a.severity] - order[b.severity]);
  const L = [title(`Findings (${F.length})`)];
  if (!F.length) L.push('No heuristic matched.');
  for (const f of F) {
    L.push(`\n[${f.severity.toUpperCase()}] ${f.title}`);
    L.push(`  evidence:  ${f.evidence}`);
    L.push(`  heuristic: ${f.heuristic}`);
    if (f.frames.length) L.push(`  frames:    ${f.frames.join(', ')}`);
  }
  L.push(section('Heuristics evaluated'));
  for (const [k, v] of Object.entries(FINDING_HEURISTICS)) L.push(`${k}: ${v}`);
  L.push('\nCleartext-authentication findings state the fact only; no credential values are extracted or shown.');
  const w = warningsBlock(R); if (w) L.push(w);
  return L.join('\n');
}

// --- pcap_filter ---------------------------------------------------------------------
function pcapFilterImpl(input, pcapFilterExpr, pcapFilterOutput, pcapMaxDecoded) {
  const R = getAnalysis(input, pcapMaxDecoded); if (err(R)) return R;
  let expr = null;
  const text = String(pcapFilterExpr || '').trim();
  if (text) { try { expr = parseFilter(text); } catch (e) { return `Error: filter "${text}": ${e.message}.`; } }
  const out = (pcapFilterOutput || 'list').toLowerCase();
  if (out === 'pcap') {
    const pk = [];
    filterPackets(R, expr, (pkt) => pk.push({ tsSec: pkt.tsSec, tsNs: pkt.tsNs, linktype: pkt.linktype, data: pkt.data, origlen: pkt.origlen }));
    if (!pk.length) return `Error: no packets match "${text}".`;
    const lts = new Set(pk.map((p) => p.linktype));
    return dataUrl(writeCapture(pk), lts.size > 1 ? 'application/x-pcapng' : 'application/vnd.tcpdump.pcap');
  }
  const rows = [];
  const n = filterPackets(R, expr, (pkt, f, d, app, info) => {
    rows.push([pkt.no, rel(R, pkt.noTimestamp ? null : pkt.ts), f.src || (d.eth ? d.eth.src : '') || (d.usb ? `${d.usb.bus}.${d.usb.device}.${d.usb.endpoint}` : ''), f.dst || (d.eth ? d.eth.dst : '') || (d.usb ? 'host' : ''), protoLabel(d, app), pkt.origlen, infoLine(d, f, app, info)]);
  });
  return [title(`Packets matching ${text ? `"${text}"` : '(no filter)'}: ${n} of ${R.capture.packets}`), table(['No.', 'Time', 'Source', 'Destination', 'Protocol', 'Length', 'Info'], rows)].join('\n');
}

// --- pcap_usb_keystrokes ---------------------------------------------------------------
function pcapUsbKeystrokesImpl(input, pcapUsbMode, pcapMouseWidth, pcapMaxDecoded) {
  const R = getAnalysis(input, pcapMaxDecoded); if (err(R)) return R;
  const mode = (pcapUsbMode || 'keyboard').toLowerCase();
  if (!R.usb.transfers) return 'Error: the capture contains no USB packets (link types USB Linux 189/220 or USBPcap 249 expected).';
  const L = [title('USB HID decoding')];
  if (!R.usb.hid.length) L.push('No interrupt IN reports found.');
  for (const g of R.usb.hid) {
    if (mode === 'keyboard' && g.kind !== 'keyboard') continue;
    if (mode === 'mouse' && g.kind !== 'mouse') continue;
    L.push(section(`Device ${g.id} (bus.device.endpoint): ${g.kind}, ${g.reports} reports, report lengths ${Object.entries(g.lengths).map(([k, v]) => `${k}B x${v}`).join(', ')}`));
    if (g.kind === 'keyboard') {
      const k = decodeKeyboard(g);
      L.push(`Keystrokes: ${k.strokes.length}`);
      L.push('\nTyped text (backspace, arrows and enter applied):');
      L.push(k.typed);
      L.push('\nKey sequence (special keys as <NAME>):');
      L.push(k.keys);
      L.push('\nPer keystroke:');
      for (const s of k.strokes) L.push(`frame ${s.frame}  ${s.ch !== null ? JSON.stringify(s.ch) : `<${s.name}>`}  usage 0x${s.code.toString(16).padStart(2, '0')}  modifiers 0x${s.modifiers.toString(16).padStart(2, '0')}`);
    } else if (g.kind === 'mouse') {
      const m = decodeMouse(g, pcapMouseWidth);
      L.push(`Reports: ${m.reports}, final relative position (${m.end.x}, ${m.end.y}), points drawn with left button held: ${m.drawnPoints}`);
      for (const c of m.clicks) L.push(`click ${c.button} at (${c.x}, ${c.y}) frame ${c.frame}`);
      if (m.canvas) { L.push('\nPath while the left button was held (y grows downwards):'); L.push(m.canvas); }
    } else {
      for (const e of g.events) L.push(`frame ${e.frame}  ${bytesToHex(e.data)}`);
    }
  }
  return L.join('\n');
}

// --- pcap_export_iocs ------------------------------------------------------------------
function pcapExportIocsImpl(input, pcapIocFormat, pcapMaxDecoded) {
  const R = getAnalysis(input, pcapMaxDecoded); if (err(R)) return R;
  const items = [];
  const seen = new Set();
  const add = (type, value, ctx) => { if (!value) return; const k = `${type}|${value}`; if (seen.has(k)) return; seen.add(k); items.push({ type, value, context: ctx }); };
  for (const e of R.endpoints) add(e.address.includes(':') ? 'ipv6' : 'ipv4', e.address, e.private ? 'private/special range' : 'public');
  for (const m of R.dns) {
    for (const q of m.questions) if (m.proto === 'DNS' && !/\.(in-addr|ip6)\.arpa$/i.test(q.name) && q.name !== '<Root>') add('domain', q.name.toLowerCase(), `DNS query frame ${m.frame}`);
    for (const a of m.answers) if (a.type === 5) add('domain', a.data.toLowerCase(), `CNAME frame ${m.frame}`);
  }
  for (const t of R.http) if (t.req) {
    const host = t.req.host || t.server;
    if (t.req.host && !/^[\d.:[\]]+$/.test(t.req.host.split(':')[0])) add('domain', t.req.host.split(':')[0].toLowerCase(), `HTTP Host frame ${t.req.frame}`);
    add('url', /^https?:\/\//i.test(t.req.uri) ? t.req.uri : `http://${host}${t.req.uri}`, `frame ${t.req.frame}`);
    if (t.req.userAgent) add('user-agent', t.req.userAgent, `frame ${t.req.frame}`);
  }
  for (const t of R.tls) {
    if (t.sni) add('domain', t.sni.toLowerCase(), `TLS SNI stream ${t.stream}`);
    if (t.ja3) add('ja3', t.ja3, `client ${t.client}`);
    if (t.ja4) add('ja4', t.ja4, `client ${t.client}`);
    if (t.ja3s) add('ja3s', t.ja3s, `server ${t.server}`);
    if (t.ja4s) add('ja4s', t.ja4s, `server ${t.server}`);
    for (const c of t.certificates || []) { add('x509-sha1', c.sha1, c.subject); for (const s of c.san || []) if (!/^[\d.]+$/.test(s)) add('domain', s.toLowerCase().replace(/^\*\./, ''), 'certificate SAN'); }
  }
  for (const q of R.quic) { if (q.sni) add('domain', q.sni.toLowerCase(), `QUIC SNI flow ${q.flow}`); if (q.ja4) add('ja4', q.ja4, `QUIC client ${q.client}`); }
  for (const s of R.ssh) { const ci = s.clientInfo, si = s.serverInfo; if (ci.hassh) add('hassh', ci.hassh, ci.banner || ''); if (si.hasshServer) add('hasshserver', si.hasshServer, si.banner || ''); if (ci.banner) add('ssh-banner', ci.banner, 'client'); if (si.banner) add('ssh-banner', si.banner, 'server'); }
  for (const f of R.files) { add('sha256', f.sha256, `${f.source} ${f.name}`); add('md5', f.md5, `${f.source} ${f.name}`); add('filename', f.name, `${f.source} frame ${f.frame}`); }
  for (const d of R.dhcp) { if (d.hostname) add('hostname', d.hostname, `DHCP ${d.chaddr}`); if (d.vendorClass) add('dhcp-vendor-class', d.vendorClass, d.chaddr); }
  const fmt = (pcapIocFormat || 'text').toLowerCase();
  if (fmt === 'json') return JSON.stringify(items, null, 2);
  if (fmt === 'csv') return ['type,value,context', ...items.map((i) => [i.type, i.value, i.context].map((x) => `"${String(x).replace(/"/g, '""')}"`).join(','))].join('\n');
  if (fmt === 'values') return items.map((i) => i.value).join('\n');
  const L = [title(`Indicators (${items.length})`)];
  const types = [...new Set(items.map((i) => i.type))];
  for (const t of types) { const g = items.filter((i) => i.type === t); L.push(section(`${t} (${g.length})`)); for (const i of g) L.push(`${i.value}${i.context ? `    # ${i.context}` : ''}`); }
  return L.join('\n');
}

// --- pcap_to_json ----------------------------------------------------------------------
function jsonSafe(R, withPackets) {
  const strip = (k, v) => {
    if (typeof v === 'string') return redactText(v);
    if (v instanceof Uint8Array) return { bytes: v.length };
    if (v instanceof Set) return [...v];
    if (v instanceof Map) return Object.fromEntries(v);
    if (k === 'events' && Array.isArray(v) && v.length && v[0] && v[0].data instanceof Uint8Array) return v.map((e) => ({ frame: e.frame, data: bytesToHex(e.data) }));
    return v;
  };
  const obj = { ...R };
  obj.files = R.files.map((f) => { const { data: _omit, ...rest } = f; void _omit; return rest; });
  obj.http = R.http.map((t) => ({ stream: t.stream, client: t.client, server: t.server, request: t.req ? { frame: t.req.frame, method: t.req.method, uri: t.req.uri, version: t.req.version, headers: t.req.headers.map(([k, v]) => [k, isSensitiveHeader(k) ? maskHeaderValue(v) : v]), bodyBytes: t.req.body ? t.req.body.length : 0 } : null, response: t.res ? { frame: t.res.frame, status: t.res.status, reason: t.res.reason, version: t.res.version, headers: t.res.headers.map(([k, v]) => [k, isSensitiveHeader(k) ? maskHeaderValue(v) : v]), wireBytes: t.res.rawBody.length, bodyBytes: t.res.body ? t.res.body.length : 0, encoding: t.res.encoding || '', decodeError: t.res.decodeError || '' } : null }));
  obj.smb = R.smb.map(({ carved, ...rest }) => ({ ...rest, carved: carved.map((c) => ({ name: c.name, bytes: c.data.length, complete: c.complete })) }));
  if (withPackets) {
    obj.packets = [];
    filterPackets(R, null, (pkt, f, d, app, info) => obj.packets.push({ no: pkt.no, time: pkt.noTimestamp ? null : pkt.ts, len: pkt.origlen, caplen: pkt.caplen, layers: d.layers.concat(app ? [app] : []), src: f.src || (d.eth ? d.eth.src : ''), dst: f.dst || (d.eth ? d.eth.dst : ''), sport: f.sport, dport: f.dport, stream: f.stream, info: infoLine(d, f, app, info) }));
  }
  return JSON.stringify(obj, strip, 2);
}

function pcapToJsonImpl(input, pcapJsonPackets, pcapMaxDecoded) {
  const R = getAnalysis(input, pcapMaxDecoded); if (err(R)) return R;
  const withPackets = pcapJsonPackets === true || pcapJsonPackets === 'true';
  return jsonSafe(R, withPackets);
}

// --- structured entry point for the File Analyzer ----------------------------------------
export function analyzePcapForView(bytes, opts = {}) {
  if (!(bytes instanceof Uint8Array)) bytes = toBytes(bytes);
  if (!detectFormat(bytes)) return { error: 'not a pcap, pcapng or snoop capture' };
  return analyzePcap(bytes, opts);
}

// --- catalogue -------------------------------------------------------------------------
export const PARAMS = {
  pcapMaxDecoded: { type: 'number', label: 'Decoded size limit (MiB)', description: 'Limit for HTTP content decoding per object and for a gzip/zstd-compressed capture file; reported when hit', default: 1024 },
  pcapObject: { type: 'number', label: 'Object index', description: 'Carved object to return as a data URL (-1 lists objects)', default: -1 },
  pcapStream: { type: 'string', label: 'Stream', description: 'TCP stream index (e.g. 3) or udp:N for a UDP flow', default: '0', placeholder: '0' },
  pcapFollowFormat: { type: 'select', label: 'Format', description: 'How to render the stream', default: 'ascii', options: [{ value: 'ascii', label: 'ASCII' }, { value: 'markers', label: 'ASCII with direction markers' }, { value: 'hex', label: 'Hex dump (server indented)' }, { value: 'raw', label: 'Raw hex (redacted unless show unredacted is set)' }, { value: 'dataurl', label: 'Data URL (redacted unless show unredacted is set)' }] },
  pcapFollowDirection: { type: 'select', label: 'Direction', description: 'Which side of the conversation to show', default: 'both', options: [{ value: 'both', label: 'Both' }, { value: 'client', label: 'Client to server' }, { value: 'server', label: 'Server to client' }] },
  pcapFilterExpr: { type: 'string', label: 'Display filter', description: 'e.g. ip.addr == 10.0.0.0/8 and (dns or tcp.port == 443) and not frame.number in {1..10}', default: '', placeholder: 'tcp.port == 80 and ip.src == 192.168.1.10' },
  pcapFilterOutput: { type: 'select', label: 'Output', description: 'Packet list (redacted) or the matching packets as a capture file', default: 'list', options: [{ value: 'list', label: 'Packet list' }, { value: 'pcap', label: 'Filtered capture: raw packets, not redacted (data URL)' }] },
  pcapUnredacted: { type: 'boolean', label: 'Show unredacted', description: 'Show authentication values as captured (for your own capture only); off by default', default: false },
  pcapUsbMode: { type: 'select', label: 'Devices', description: 'Which HID devices to decode', default: 'keyboard', options: [{ value: 'keyboard', label: 'Keyboards' }, { value: 'mouse', label: 'Mice' }, { value: 'all', label: 'All HID endpoints' }] },
  pcapMouseWidth: { type: 'number', label: 'Mouse canvas width', description: 'Columns for the ASCII rendering of the mouse path', default: 100 },
  pcapIocFormat: { type: 'select', label: 'Format', description: 'Indicator list format', default: 'text', options: [{ value: 'text', label: 'Grouped text' }, { value: 'values', label: 'Values only' }, { value: 'csv', label: 'CSV' }, { value: 'json', label: 'JSON' }] },
  pcapJsonPackets: { type: 'boolean', label: 'Include packet list', description: 'Add one entry per packet to the JSON (large for big captures)', default: false },
};

const C = 'networking';
// Every text result passes through the redaction layer. Data URLs are produced only by
// paths that already redact (objects, follow) or that are labelled raw (filtered capture).
function redacted(fn, rawAllowed) {
  return (...args) => {
    const out = fn(...args);
    if (typeof out !== 'string') return out;
    if (out.startsWith('data:')) return out;
    if (rawAllowed && rawAllowed(args)) return out;
    return redactText(out);
  };
}
const followRaw = (args) => args[4] === true || args[4] === 'true';
export const pcapSummary = redacted(pcapSummaryImpl);
export const pcapDns = redacted(pcapDnsImpl);
export const pcapHttp = redacted(pcapHttpImpl);
export const pcapTls = redacted(pcapTlsImpl);
export const pcapStreams = redacted(pcapStreamsImpl);
export const pcapFollowStream = redacted(pcapFollowStreamImpl, followRaw);
export const pcapFiles = redacted(pcapFilesImpl);
export const pcapFindings = redacted(pcapFindingsImpl);
export const pcapFilter = redacted(pcapFilterImpl);
export const pcapUsbKeystrokes = redacted(pcapUsbKeystrokesImpl);
export const pcapExportIocs = redacted(pcapExportIocsImpl);
export const pcapToJson = redacted(pcapToJsonImpl);
export const OPS = [
  { id: 'pcap_summary', name: 'PCAP Summary', category: C, func: (input, pcapMaxDecoded) => pcapSummary(input, pcapMaxDecoded), params: ['pcapMaxDecoded'] },
  { id: 'pcap_dns', name: 'PCAP DNS', category: C, func: (input, pcapMaxDecoded) => pcapDns(input, pcapMaxDecoded), params: ['pcapMaxDecoded'] },
  { id: 'pcap_http', name: 'PCAP HTTP', category: C, func: (input, pcapObject, pcapMaxDecoded) => pcapHttp(input, pcapObject, pcapMaxDecoded), params: ['pcapObject', 'pcapMaxDecoded'] },
  { id: 'pcap_tls', name: 'PCAP TLS / QUIC', category: C, func: (input, pcapMaxDecoded) => pcapTls(input, pcapMaxDecoded), params: ['pcapMaxDecoded'] },
  { id: 'pcap_streams', name: 'PCAP Streams', category: C, func: (input, pcapMaxDecoded) => pcapStreams(input, pcapMaxDecoded), params: ['pcapMaxDecoded'] },
  { id: 'pcap_follow_stream', name: 'PCAP Follow Stream', category: C, func: (input, pcapStream, pcapFollowFormat, pcapFollowDirection, pcapUnredacted, pcapMaxDecoded) => pcapFollowStream(input, pcapStream, pcapFollowFormat, pcapFollowDirection, pcapUnredacted, pcapMaxDecoded), params: ['pcapStream', 'pcapFollowFormat', 'pcapFollowDirection', 'pcapUnredacted', 'pcapMaxDecoded'] },
  { id: 'pcap_files', name: 'PCAP Files', category: C, func: (input, pcapObject, pcapUnredacted, pcapMaxDecoded) => pcapFiles(input, pcapObject, pcapUnredacted, pcapMaxDecoded), params: ['pcapObject', 'pcapUnredacted', 'pcapMaxDecoded'] },
  { id: 'pcap_findings', name: 'PCAP Findings', category: C, func: (input, pcapMaxDecoded) => pcapFindings(input, pcapMaxDecoded), params: ['pcapMaxDecoded'] },
  { id: 'pcap_filter', name: 'PCAP Filter', category: C, func: (input, pcapFilterExpr, pcapFilterOutput, pcapMaxDecoded) => pcapFilter(input, pcapFilterExpr, pcapFilterOutput, pcapMaxDecoded), params: ['pcapFilterExpr', 'pcapFilterOutput', 'pcapMaxDecoded'] },
  { id: 'pcap_usb_keystrokes', name: 'PCAP USB Keystrokes', category: C, func: (input, pcapUsbMode, pcapMouseWidth) => pcapUsbKeystrokes(input, pcapUsbMode, pcapMouseWidth), params: ['pcapUsbMode', 'pcapMouseWidth'] },
  { id: 'pcap_export_iocs', name: 'PCAP Export IOCs', category: C, func: (input, pcapIocFormat, pcapMaxDecoded) => pcapExportIocs(input, pcapIocFormat, pcapMaxDecoded), params: ['pcapIocFormat', 'pcapMaxDecoded'] },
  { id: 'pcap_to_json', name: 'PCAP To JSON', category: C, func: (input, pcapJsonPackets, pcapMaxDecoded) => pcapToJson(input, pcapJsonPackets, pcapMaxDecoded), params: ['pcapJsonPackets', 'pcapMaxDecoded'] },
];

void isPrivateIp;
