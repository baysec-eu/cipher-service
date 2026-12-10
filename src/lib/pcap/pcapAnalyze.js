// analyzePcap(bytes, opts): one streaming pass over the capture, then stream
// reassembly, application-layer parsing, carved objects and expert findings.
import { readCapture } from './pcapReader.js';
import { decodePacket, newDecodeContext, IP_PROTOS } from './pcapDecode.js';
import { FlowTracker, dirData, frameAt } from './pcapTcp.js';
import { parseDns, baseDomain, shannon, isReverseZone, DNS_TUNNEL_THRESHOLDS } from './pcapDns.js';
import { looksLikeHttpRequest, looksLikeHttpResponse, parseHttpStream, parseH2Stream, httpObjectName, httpUploadName, hdr, H2_PREFACE } from './pcapHttp.js';
import { looksLikeTls, parseTlsRecords, parseHello, fingerprints, certificateList, summariseCert, parseQuicDatagram, assembleCrypto, isQuicLongHeader, TLS_VERSIONS, CIPHERS } from './pcapTls.js';
import { parseSsh, parseDhcp, parseSmbStream, parseKerberos, parseKerberosStream, parseLdapStream, parseLdapMessages, parseSnmp, parseNtp, parseSip, parseModbusStream, parseDnp3, parseS7Stream, parseFtp, parseSmtp, parsePop3, parseImap, parseTelnet, parseTftpRequest, etypeName } from './pcapProto.js';
import { describeDescriptor, classifyHidEndpoints } from './pcapUsb.js';
import { md5Hex, sha256Hex, bytesToHex } from '../binary/binUtils.js';
import { redactBytesAsText } from './pcapRedact.js';
import { identifyFile } from '../binary/fileIdentify.js';
import { sha1 } from '@noble/hashes/legacy.js';

export const DEFAULT_MAX_DECODED = 256 * 1024 * 1024;

class IntList {
  constructor() { this.a = new Int32Array(1024); this.n = 0; }
  push(v) { if (this.n === this.a.length) { const b = new Int32Array(this.a.length * 2); b.set(this.a); this.a = b; } this.a[this.n++] = v; }
  get(i) { return i < this.n ? this.a[i] : -1; }
}

function ascii(b, s, e) { let o = ''; for (let i = s; i < e && i < b.length; i++) o += String.fromCharCode(b[i]); return o; }
function inc(m, k, n = 1) { m.set(k, (m.get(k) || 0) + n); }

const UDP_APPS = { 53: 'dns', 5353: 'mdns', 5355: 'llmnr', 137: 'nbns', 138: 'nbdgm', 67: 'dhcp', 68: 'dhcp', 547: 'dhcpv6', 546: 'dhcpv6', 161: 'snmp', 162: 'snmp', 123: 'ntp', 5060: 'sip', 69: 'tftp', 88: 'kerberos', 389: 'cldap', 514: 'syslog', 1900: 'ssdp', 500: 'isakmp', 4500: 'ipsec-nat-t', 1194: 'openvpn', 51820: 'wireguard', 3478: 'stun', 20000: 'dnp3', 443: 'quic', 1812: 'radius', 1813: 'radius' };
const TCP_PORT_APPS = { 80: 'http', 8080: 'http', 443: 'tls', 22: 'ssh', 21: 'ftp', 23: 'telnet', 25: 'smtp', 587: 'smtp', 110: 'pop3', 143: 'imap', 445: 'smb', 139: 'smb', 88: 'kerberos', 389: 'ldap', 3268: 'ldap', 53: 'dns', 502: 'modbus', 20000: 'dnp3', 102: 's7comm', 3389: 'rdp', 5060: 'sip', 1433: 'tds', 3306: 'mysql', 5432: 'postgresql', 6379: 'redis', 27017: 'mongodb', 5900: 'vnc', 135: 'dcerpc' };

// endpoint text: IPv6 addresses in brackets
export function ep(ip, port) { return String(ip).includes(':') ? `[${ip}]:${port}` : `${ip}:${port}`; }

function isPrivateIp(ip) {
  if (ip.includes(':')) return /^(fe80|fc|fd|::1$|::$|ff)/i.test(ip);
  const p = ip.split('.').map(Number);
  return p[0] === 10 || p[0] === 127 || (p[0] === 172 && p[1] >= 16 && p[1] < 32) || (p[0] === 192 && p[1] === 168) || (p[0] === 169 && p[1] === 254) || p[0] >= 224 || p[0] === 0 || (p[0] === 100 && p[1] >= 64 && p[1] < 128) || ip === '255.255.255.255';
}

function classifyTcp(st) {
  const c = firstBytes(st, 0), s = firstBytes(st, 1);
  const port = st.sport;
  if (!c.length && !s.length) return null;
  if (c.length >= 24 && ascii(c, 0, 24) === H2_PREFACE) return 'http2';
  if (looksLikeHttpRequest(c) || looksLikeHttpResponse(s)) {
    if (c.length && /\r\nupgrade: *h2c/i.test(ascii(c, 0, Math.min(c.length, 4096)))) return 'http2';
    return 'http';
  }
  if (looksLikeTls(c) || (!c.length && looksLikeTls(s))) return 'tls';
  if (ascii(c, 0, 4) === 'SSH-' || ascii(s, 0, 4) === 'SSH-') return 'ssh';
  if (c.length >= 8 && c[0] === 0 && (c[4] === 0xfe || c[4] === 0xff || c[4] === 0xfd) && ascii(c, 5, 8) === 'SMB') return 'smb';
  if (c.length >= 2 && c[0] === 0x81 && (port === 139)) return 'smb';
  if (port === 88 && c.length > 4) return 'kerberos';
  if ((port === 389 || port === 3268) && c.length && (c[0] === 0x30 || c.length >= 4)) return 'ldap';
  if (port === 21 || /^220[ -].*ftp/i.test(ascii(s, 0, 128))) return port === 21 || /^(USER|AUTH|FEAT|SYST)\b/i.test(ascii(c, 0, 8)) ? 'ftp' : 'smtp-or-ftp';
  if (/^220[ -]/.test(ascii(s, 0, 4)) && /^(EHLO|HELO)/i.test(ascii(c, 0, 4))) return 'smtp';
  if (ascii(s, 0, 3) === '+OK') return 'pop3';
  if (/^\* (OK|PREAUTH)/.test(ascii(s, 0, 8))) return 'imap';
  if (port === 23 || (s[0] === 0xff && s[1] >= 251 && s[1] <= 254)) return 'telnet';
  if (port === 502) return 'modbus';
  if (port === 102 && c[0] === 3) return 's7comm';
  if (port === 20000 || (c[0] === 0x05 && c[1] === 0x64)) return 'dnp3';
  if (port === 53 && c.length > 2) return 'dns';
  if (port === 25 || port === 587) return 'smtp';
  return TCP_PORT_APPS[port] ? `${TCP_PORT_APPS[port]}?` : (c.length || s.length ? 'data' : null);
}

function firstBytes(st, dir) {
  for (const c of st.chunks) if (c.dir === dir && c.data.length) {
    if (c.data.length >= 64) return c.data;
    return dirData(st, dir).subarray(0, 4096);
  }
  return new Uint8Array(0);
}

function hashes(data) {
  return { md5: md5Hex(data), sha1: bytesToHex(sha1(data)), sha256: sha256Hex(data) };
}

// ---------------------------------------------------------------------------
export function analyzePcap(bytes, opts = {}) {
  const t0 = Date.now();
  const maxDecoded = opts.maxDecoded > 0 ? opts.maxDecoded : DEFAULT_MAX_DECODED;
  const R = {
    capture: null, hierarchy: [], conversations: { eth: [], ip: [], tcp: [], udp: [] }, endpoints: [], ports: [],
    streams: [], udpFlows: [], dns: [], http: [], http2: [], tls: [], quic: [], ssh: [], dhcp: [], smb: [], kerberos: [], ldap: [],
    ftp: [], smtp: [], pop3: [], imap: [], telnet: [], snmp: [], ntp: [], sip: [], ics: [], arp: [], icmp: [], wifi: { aps: [], clients: [], eapol: [] },
    usb: { devices: [], hid: [], transfers: 0 }, bluetooth: null, sctp: [], tunnels: [], files: [], cleartextAuth: [], findings: [], warnings: [],
  };
  const ctx = newDecodeContext();
  const tracker = new FlowTracker();
  const pktFlow = new IntList();
  const phs = new Map();
  const ethConv = new Map(), ipConv = new Map(), endpoints = new Map(), portStats = new Map();
  const decodeWarn = new Map();
  const icmpEcho = new Map();
  const arpClaims = new Map();
  const aps = new Map(), clients = new Map(), eapol = new Map();
  const usbDevices = new Map(), usbHid = [], devHints = new Map();
  const btCounts = new Map(), sctpAssoc = new Map(), tunnelCounts = new Map();
  const quicFlows = new Map();
  const tftpReq = [];
  let first = Infinity, last = -Infinity, totalBytes = 0, count = 0, snapCut = 0, noTs = 0;
  const linkCounts = new Map();

  const meta = readCapture(bytes, (pkt) => {
    count++;
    totalBytes += pkt.origlen;
    if (!pkt.noTimestamp) { if (pkt.ts < first) first = pkt.ts; if (pkt.ts > last) last = pkt.ts; } else noTs++;
    if (pkt.snapCut) snapCut++;
    inc(linkCounts, pkt.linktype);
    const d = decodePacket(pkt, ctx);
    if (d.warnings) for (const w of d.warnings) { const k = w.replace(/\d+/g, 'N'); const e = decodeWarn.get(k); if (e) e.count++; else decodeWarn.set(k, { text: w, count: 1, frame: pkt.no }); }
    let flowId = -1;
    let app = null;
    const ip = d.ip || d.outerIp;
    if (d.tunnel) inc(tunnelCounts, d.tunnel);
    if (d.eth && d.eth.src && d.eth.dst) {
      const k = d.eth.src < d.eth.dst ? `${d.eth.src}|${d.eth.dst}` : `${d.eth.dst}|${d.eth.src}`;
      let c = ethConv.get(k);
      if (!c) { c = { a: d.eth.src < d.eth.dst ? d.eth.src : d.eth.dst, b: d.eth.src < d.eth.dst ? d.eth.dst : d.eth.src, packetsAB: 0, packetsBA: 0, bytesAB: 0, bytesBA: 0, start: pkt.ts, end: pkt.ts }; ethConv.set(k, c); }
      if (d.eth.src === c.a) { c.packetsAB++; c.bytesAB += pkt.origlen; } else { c.packetsBA++; c.bytesBA += pkt.origlen; }
      c.end = pkt.ts;
    }
    if (ip) {
      const k = ip.src < ip.dst ? `${ip.src}|${ip.dst}` : `${ip.dst}|${ip.src}`;
      let c = ipConv.get(k);
      if (!c) { c = { a: ip.src < ip.dst ? ip.src : ip.dst, b: ip.src < ip.dst ? ip.dst : ip.src, packetsAB: 0, packetsBA: 0, bytesAB: 0, bytesBA: 0, start: pkt.ts, end: pkt.ts, firstFrame: pkt.no }; ipConv.set(k, c); }
      if (ip.src === c.a) { c.packetsAB++; c.bytesAB += pkt.origlen; } else { c.packetsBA++; c.bytesBA += pkt.origlen; }
      c.end = pkt.ts;
      for (const [addr, tx] of [[ip.src, true], [ip.dst, false]]) {
        let e = endpoints.get(addr);
        if (!e) { e = { address: addr, packets: 0, bytes: 0, txPackets: 0, txBytes: 0, rxPackets: 0, rxBytes: 0 }; endpoints.set(addr, e); }
        e.packets++; e.bytes += pkt.origlen;
        if (tx) { e.txPackets++; e.txBytes += pkt.origlen; } else { e.rxPackets++; e.rxBytes += pkt.origlen; }
      }
    }
    if (d.l4 === 'tcp' && d.ip) {
      const { stream } = tracker.addTcp(d, pkt);
      flowId = stream.index;
      if (d.tcp.payload.length) inc(stream.pathCounts || (stream.pathCounts = new Map()), d.layers.join(':'));
      portStat(portStats, 'tcp', stream.sport, pkt.origlen);
    } else if (d.l4 === 'udp' && d.udp) {
      const { flow, dir } = tracker.addUdp(d, pkt);
      flowId = -(flow.index + 2);
      portStat(portStats, 'udp', flow.sport, pkt.origlen);
      app = udpApp(d, pkt, flow, dir);
      if (app) flow.app = flow.app || app;
    } else if (d.icmp) {
      const ic = d.icmp;
      if (ic.echo === 'request' && ip) {
        const k = `${ip.src}>${ip.dst}`;
        let e = icmpEcho.get(k);
        if (!e) { e = { src: ip.src, dst: ip.dst, count: 0, bytes: 0, sizes: new Map(), payloads: new Set(), frames: [], standard: 0, maxLen: 0, printable: 0, entropySum: 0 }; icmpEcho.set(k, e); }
        const p = ic.payload || new Uint8Array(0);
        e.count++; e.bytes += p.length; inc(e.sizes, p.length); e.maxLen = Math.max(e.maxLen, p.length);
        if (e.payloads.size < 100000) e.payloads.add(bytesToHex(p.subarray(0, 64)) + ':' + p.length);
        e.frames.push(pkt.no);
        if (standardPingPayload(p)) e.standard++;
        let pr = 0; for (const x of p) if (x >= 0x20 && x < 0x7f) pr++;
        if (p.length && pr / p.length > 0.9) e.printable++;
        e.entropySum += entropyOf(p);
      }
      R.icmp.push({ frame: pkt.no, ts: pkt.ts, src: ip ? ip.src : '', dst: ip ? ip.dst : '', ver: ic.ver, type: ic.type, code: ic.code, echo: ic.echo || '', id: ic.id, seq: ic.seq, len: ic.payload ? ic.payload.length : 0 });
    } else if (d.sctp && ip) {
      const s = d.sctp;
      const k = `${ip.src < ip.dst ? ip.src : ip.dst}|${ip.src < ip.dst ? ip.dst : ip.src}|${Math.min(s.sport, s.dport)}|${Math.max(s.sport, s.dport)}`;
      let a = sctpAssoc.get(k);
      if (!a) { a = { a: `${ep(ip.src, s.sport)}`, b: `${ep(ip.dst, s.dport)}`, packets: 0, chunks: new Map(), firstFrame: pkt.no }; sctpAssoc.set(k, a); }
      a.packets++;
      for (const c of s.chunks) inc(a.chunks, c.type + (c.ppid !== undefined ? ` (ppid ${c.ppid})` : ''));
    }
    if (d.arp && !d.arp.unsupported) {
      const a = d.arp;
      R.arp.push({ frame: pkt.no, op: a.op === 1 ? 'request' : a.op === 2 ? 'reply' : `op ${a.op}`, senderMac: a.sha, senderIp: a.spa, targetMac: a.tha, targetIp: a.tpa, gratuitous: a.spa === a.tpa });
      if (a.op === 2 || a.spa === a.tpa) {
        if (a.spa !== '0.0.0.0') {
          let m = arpClaims.get(a.spa);
          if (!m) { m = new Map(); arpClaims.set(a.spa, m); }
          if (!m.has(a.sha)) m.set(a.sha, []);
          m.get(a.sha).push(pkt.no);
        }
      }
    }
    if (d.wlan) wifiRecord(d.wlan, pkt, aps, clients);
    if (d.eapol) {
      const w = d.wlan;
      const ap = w ? w.bssid : (d.eth ? d.eth.src : '');
      const cl = w ? (w.sa === w.bssid ? w.da : w.sa) : (d.eth ? d.eth.dst : '');
      const k = `${ap}|${cl}`;
      let e = eapol.get(k);
      if (!e) { e = { ap, client: cl, messages: [], eap: 0 }; eapol.set(k, e); }
      if (d.eapol.msg) e.messages.push({ msg: d.eapol.msg, frame: pkt.no });
      if (d.eapol.eap) e.eap++;
    }
    if (d.usb) usbRecord(d.usb, pkt, usbDevices, usbHid, devHints, R);
    if (d.bt) inc(btCounts, d.bt.type);
    // protocol hierarchy (TCP application labels added after stream classification)
    const path = d.layers.join(':') + (app ? `:${app}` : '');
    const ph = phs.get(path);
    if (ph) { ph.packets++; ph.bytes += pkt.origlen; } else phs.set(path, { packets: 1, bytes: pkt.origlen });
    pktFlow.push(flowId);
  });

  function udpApp(d, pkt, flow, dir) {
    const u = d.udp, p = u.payload;
    const ports = [u.sport, u.dport];
    const has = (x) => ports.includes(x);
    const src = (d.ip || d.outerIp).src, dst = (d.ip || d.outerIp).dst;
    const base = { frame: pkt.no, ts: pkt.ts, src, dst, sport: u.sport, dport: u.dport };
    if (has(53) || has(5353) || has(5355) || has(137)) {
      const proto = has(53) ? 'DNS' : has(5353) ? 'mDNS' : has(5355) ? 'LLMNR' : 'NBNS';
      const m = parseDns(p, { nbns: proto === 'NBNS', lenient: true });
      if (m) { R.dns.push({ ...base, proto, transport: 'udp', ...m }); return proto.toLowerCase(); }
    }
    if (has(67) || has(68)) { const x = parseDhcp(p); if (x) { R.dhcp.push({ ...base, ...x }); return 'dhcp'; } }
    if (has(161) || has(162)) { const x = parseSnmp(p); if (x) { R.snmp.push({ ...base, ...x }); return 'snmp'; } }
    if (has(123)) { const x = parseNtp(p); if (x) { R.ntp.push({ ...base, ...x }); return 'ntp'; } }
    if (has(5060)) { const x = parseSip(p); if (x) { R.sip.push({ ...base, ...x }); return 'sip'; } }
    if (has(88)) { const x = parseKerberos(p); if (x) { R.kerberos.push({ ...base, transport: 'udp', ...x }); return 'kerberos'; } }
    if (has(389)) { const x = parseLdapMessages(p); if (x && x.length) { for (const m of x) R.ldap.push({ ...base, transport: 'udp', ...m }); return 'cldap'; } }
    if (has(20000)) { const x = parseDnp3(p); if (x) { R.ics.push({ ...base, proto: 'DNP3', ...x }); return 'dnp3'; } }
    if (u.dport === 69) { const x = parseTftpRequest(p); if (x) { tftpReq.push({ ...base, ...x }); return 'tftp'; } }
    if ((has(443) || has(8443) || has(4433)) && isQuicLongHeader(p)) {
      let q = quicFlows.get(flow.index);
      if (!q) { q = { flow, crypto: [], keyDcid: null, versions: new Set(), packets: 0, frames: [], firstFrame: pkt.no, decryptErrors: 0, types: new Map() }; quicFlows.set(flow.index, q); }
      q.packets++;
      if (dir === 0) {
        const pk = parseQuicDatagram(p, q.keyDcid);
        for (const x of pk) {
          q.versions.add(x.version); inc(q.types, x.type);
          if (x.type === 'Initial' && x.crypto) {
            if (!q.keyDcid) q.keyDcid = x.keyDcid;
            for (const c of x.crypto) q.crypto.push(c);
            q.frames.push(pkt.no);
          } else if (x.error) q.decryptErrors++;
        }
      }
      return 'quic';
    }
    if (UDP_APPS[u.sport] && u.sport < u.dport) return UDP_APPS[u.sport];
    if (UDP_APPS[u.dport]) return UDP_APPS[u.dport];
    if (UDP_APPS[u.sport]) return UDP_APPS[u.sport];
    return null;
  }

  tracker.finish();
  R.fragOverlaps = ctx.fragOverlaps || [];
  const elapsedPass = Date.now() - t0;
  for (const [, st] of ctx.frags) R.warnings.push(`Incomplete IP fragment set (frames ${st.frames.join(', ')}); not reassembled.`);
  for (const w of decodeWarn.values()) R.warnings.push(`${w.text} (first at frame ${w.frame}${w.count > 1 ? `, ${w.count} packets` : ''})`);
  if (snapCut) R.warnings.push(`${snapCut} packet(s) were cut by the snapshot length; payload-based results may be incomplete for them.`);
  if (noTs) R.warnings.push(`${noTs} packet(s) carry no timestamp (pcapng simple packet blocks).`);

  // --- TCP application layer ---------------------------------------------
  const ftpDataPorts = [];
  for (const st of tracker.tcp) {
    st.app = classifyTcp(st);
    try { runTcpApp(st); } catch (e) { R.warnings.push(`stream ${st.index} (${st.app}): parser error ${e.message}`); }
    if (st.conflicts.length) st.conflictFrames = st.conflicts.map((c) => c.frame);
  }

  function runTcpApp(st) {
    const base = { stream: st.index, client: `${ep(st.cip, st.cport)}`, server: `${ep(st.sip, st.sport)}` };
    switch (st.app) {
      case 'http': {
        const h = parseHttpStream(st, { maxDecoded });
        for (const w of h.warnings) R.warnings.push(w);
        for (const t of h.transactions) {
          R.http.push({ ...base, ...t });
          const auth = t.req ? (hdr(t.req.headers, 'authorization') || hdr(t.req.headers, 'proxy-authorization')) : '';
          if (/^basic /i.test(auth)) R.cleartextAuth.push({ protocol: 'HTTP', method: 'HTTP Basic authentication', ...base, frames: [t.req.frame] });
        }
        if (h.upgraded) st.upgraded = true;
        break;
      }
      case 'http2': {
        const h = parseH2Stream(st);
        const objs = h.objects; delete h.objects;
        R.http2.push({ ...base, ...h });
        for (const x of objs) addFile({ source: 'HTTP2', name: `h2-stream${x.sid}-${x.dir ? 'response' : 'request'}`, data: x.data, frame: x.frame, stream: st.index, note: 'HTTP/2 DATA frames (header block not decoded)' });
        break;
      }
      case 'tls': tlsStream(st, base); break;
      case 'ssh': { const s = parseSsh(st); R.ssh.push({ ...base, clientInfo: s.client, serverInfo: s.server }); break; }
      case 'smb': { const s = parseSmbStream(st); R.smb.push({ ...base, ...s }); break; }
      case 'kerberos': for (const k of parseKerberosStream(st)) R.kerberos.push({ ...base, transport: 'tcp', ...k }); break;
      case 'ldap': for (const l of parseLdapStream(st)) { R.ldap.push({ ...base, transport: 'tcp', ...l }); if (l.cleartext) R.cleartextAuth.push({ protocol: 'LDAP', method: 'LDAP simple bind', ...base, frames: [l.frame] }); } break;
      case 'ftp': case 'smtp-or-ftp': {
        const f = parseFtp(st);
        if (!f.commands.length) { st.app = 'smtp'; return runTcpApp(st); }
        st.app = 'ftp';
        R.ftp.push({ ...base, ...f });
        for (const a of f.cleartextAuth) R.cleartextAuth.push({ protocol: 'FTP', method: a.method, ...base, frames: [a.frame] });
        for (const t of f.transfers) if (t.port) ftpDataPorts.push({ ...t, control: st });
        break;
      }
      case 'smtp': {
        const s = parseSmtp(st); R.smtp.push({ ...base, ...s, mails: s.mails.map((m) => ({ frame: m.frame, subject: m.subject, from: m.from, to: m.to, size: m.data.length })) });
        for (const a of s.cleartextAuth) R.cleartextAuth.push({ protocol: 'SMTP', method: a.method, ...base, frames: [a.frame] });
        for (const m of s.mails) addFile({ source: 'SMTP', name: `${(m.subject || 'mail').replace(/[^\w.-]+/g, '_').slice(0, 60)}.eml`, data: m.data, frame: m.frame, stream: st.index, contentType: 'message/rfc822', note: m.complete ? '' : 'message incomplete (terminator not captured)', complete: m.complete });
        break;
      }
      case 'pop3': {
        const s = parsePop3(st); R.pop3.push({ ...base, commands: s.commands, stls: s.stls, mails: s.mails.map((m) => ({ frame: m.frame, subject: m.subject, from: m.from, to: m.to, size: m.data.length })) });
        for (const a of s.cleartextAuth) R.cleartextAuth.push({ protocol: 'POP3', method: a.method, ...base, frames: [a.frame] });
        for (const m of s.mails) addFile({ source: 'POP3', name: `${(m.subject || 'mail').replace(/[^\w.-]+/g, '_').slice(0, 60)}.eml`, data: m.data, frame: m.frame, stream: st.index, contentType: 'message/rfc822', complete: m.complete });
        break;
      }
      case 'imap': { const s = parseImap(st); R.imap.push({ ...base, ...s }); for (const a of s.cleartextAuth) R.cleartextAuth.push({ protocol: 'IMAP', method: a.method, ...base, frames: [a.frame] }); break; }
      case 'telnet': { const s = parseTelnet(st); R.telnet.push({ ...base, options: s.options, loginPrompt: s.loginPrompt }); for (const a of s.cleartextAuth) R.cleartextAuth.push({ protocol: 'Telnet', method: a.method, ...base, frames: [a.frame] }); break; }
      case 'modbus': R.ics.push({ ...base, proto: 'Modbus/TCP', frame: st.firstFrame, functions: parseModbusStream(st) }); break;
      case 's7comm': R.ics.push({ ...base, proto: 'S7comm', frame: st.firstFrame, functions: parseS7Stream(st) }); break;
      case 'dnp3': { const b = dirData(st, 0); const x = parseDnp3(b); R.ics.push({ ...base, proto: 'DNP3', frame: st.firstFrame, ...(x || {}) }); break; }
      case 'dns': {
        for (let dir = 0; dir < 2; dir++) {
          const b = dirData(st, dir);
          let o = 0;
          while (o + 2 <= b.length) {
            const l = (b[o] << 8) | b[o + 1];
            if (!l || o + 2 + l > b.length) break;
            const m = parseDns(b.subarray(o + 2, o + 2 + l), { lenient: true });
            if (m) R.dns.push({ frame: frameAt(st, dir, o + 1 + l), ts: st.firstTs, src: dir ? st.sip : st.cip, dst: dir ? st.cip : st.sip, sport: dir ? st.sport : st.cport, dport: dir ? st.cport : st.sport, proto: 'DNS', transport: 'tcp', ...m });
            o += 2 + l;
          }
        }
        break;
      }
      default: break;
    }
  }

  function tlsStream(st, base) {
    const s = { ...base, frame: st.firstFrame };
    const c = parseTlsRecords(dirData(st, 0));
    const sv = parseTlsRecords(dirData(st, 1));
    const warn = [];
    if (c) {
      for (const w of c.warnings) warn.push(`client: ${w}`);
      const ch = c.handshakes.find((h) => h.type === 1 && !h.truncated);
      if (ch) {
        s.frame = frameAt(st, 0, ch.endOffset);
        try {
          const h = parseHello(ch.msg);
          s.sni = h.sni || ''; s.alpn = h.alpn || []; s.offeredVersion = TLS_VERSIONS[h.version] || `0x${h.version.toString(16)}`;
          s.cipherCount = h.ciphers.length;
          Object.assign(s, fingerprints(ch.msg));
        } catch (e) { warn.push(`ClientHello: ${e.message}`); }
      }
      s.clientAppData = c.appData;
      s.clientAlerts = c.alerts;
    }
    if (sv) {
      for (const w of sv.warnings) warn.push(`server: ${w}`);
      const sh = sv.handshakes.find((h) => h.type === 2 && !h.truncated);
      if (sh) {
        try {
          const h = parseHello(sh.msg);
          s.version = TLS_VERSIONS[h.version] || `0x${h.version.toString(16)}`;
          s.versionCode = h.version;
          s.cipher = CIPHERS[h.cipher] || `0x${h.cipher.toString(16).padStart(4, '0')}`;
          if (h.alpn && h.alpn.length) s.selectedAlpn = h.alpn[0];
          Object.assign(s, fingerprints(sh.msg));
        } catch (e) { warn.push(`ServerHello: ${e.message}`); }
      }
      const cert = sv.handshakes.find((h) => h.type === 11 && !h.truncated);
      if (sh) s.serverHelloFrame = frameAt(st, 1, sh.endOffset);
      if (cert && s.versionCode !== 0x0304) { s.certificates = certificateList(cert.msg).map(summariseCert); s.certFrame = frameAt(st, 1, cert.endOffset); }
      else if (s.versionCode === 0x0304) s.certificateNote = 'TLS 1.3: certificates are encrypted';
      s.serverAppData = sv.appData;
      s.serverAlerts = sv.alerts;
    }
    if (!c && !sv) return;
    if (warn.length) s.warnings = warn;
    R.tls.push(s);
  }

  // --- UDP: QUIC, TFTP ------------------------------------------------------
  for (const q of quicFlows.values()) {
    const f = q.flow;
    const e = { flow: f.index, client: `${ep(f.cip, f.cport)}`, server: `${ep(f.sip, f.sport)}`, frame: q.firstFrame, packets: q.packets, versions: [...q.versions].map((v) => (v === 1 ? 'QUIC v1' : v === 0x6b3343cf ? 'QUIC v2' : `0x${v.toString(16)}`)), packetTypes: Object.fromEntries(q.types) };
    const ch = q.crypto.length ? assembleCrypto(q.crypto) : null;
    if (ch && ch[0] === 1) {
      try {
        const h = parseHello(ch);
        e.sni = h.sni || ''; e.alpn = h.alpn || []; e.offeredVersion = TLS_VERSIONS[h.version] || '';
        Object.assign(e, fingerprints(ch, true));
        e.helloFrames = q.frames;
      } catch (err) { e.error = err.message; }
    } else if (q.crypto.length) e.error = 'ClientHello incomplete in captured Initial packets';
    else e.note = 'no decryptable client Initial';
    R.quic.push(e);
  }
  const udpByEndpoint = new Map();
  if (tftpReq.length) for (const f of tracker.udp) for (const k of [`${f.cip}|${f.cport}`, `${f.sip}|${f.sport}`]) { if (!udpByEndpoint.has(k)) udpByEndpoint.set(k, []); udpByEndpoint.get(k).push(f); }
  for (const t of tftpReq) {
    // data flows: client ip:port talks to a new server port
    const flows = (udpByEndpoint.get(`${t.src}|${t.sport}`) || []).filter((f) => !(f.sport === 69 || f.cport === 69));
    const blocks = new Map();
    let errMsg = '';
    for (const f of flows) {
      for (const c of f.chunks) {
        const p = c.data;
        if (p.length < 4) continue;
        const op = (p[0] << 8) | p[1];
        if (op === 3) { const n = (p[2] << 8) | p[3]; if (!blocks.has(n)) blocks.set(n, { data: p.subarray(4), frame: c.frame }); }
        if (op === 5) errMsg = ascii(p, 4, p.length).replace(/\0.*$/, '');
      }
    }
    const nums = [...blocks.keys()].sort((a, b) => a - b);
    const total = nums.reduce((n, k) => n + blocks.get(k).data.length, 0);
    const entry = { ...t, blocks: nums.length, bytes: total, error: errMsg };
    t.result = entry;
    if (nums.length) {
      const data = new Uint8Array(total);
      let o = 0; for (const k of nums) { data.set(blocks.get(k).data, o); o += blocks.get(k).data.length; }
      const missing = nums.length && nums[nums.length - 1] - nums[0] + 1 !== nums.length;
      const blk = +(t.options.blksize || 512);
      const lastLen = blocks.get(nums[nums.length - 1]).data.length;
      addFile({ source: 'TFTP', name: t.file.split(/[\\/]/).pop() || 'tftp-object', data, frame: blocks.get(nums[0]).frame, note: `${t.op}${missing ? ', missing blocks' : ''}`, complete: !missing && nums[0] === 1 && lastLen < blk });
    }
  }
  R.tftp = tftpReq.map((t) => t.result || t);

  // --- FTP data channels ----------------------------------------------------
  const tcpByPort = new Map();
  if (ftpDataPorts.length) for (const s of tracker.tcp) for (const port of new Set([s.sport, s.cport])) { if (!tcpByPort.has(port)) tcpByPort.set(port, []); tcpByPort.get(port).push(s); }
  for (const t of ftpDataPorts) {
    const p = t.port;
    const st = (tcpByPort.get(p.port) || []).find((s) => s !== t.control && s.firstFrame >= p.frame - 1 && ((p.active ? (s.cip === p.ip || s.sip === p.ip) && (s.cport === p.port || s.sport === p.port) : s.sport === p.port && (s.sip === p.ip || s.sip === t.control.sip))) && !s.ftpData);
    if (!st) continue;
    st.ftpData = true; st.app = 'ftp-data';
    const up = /^(STOR|STOU|APPE)$/.test(t.verb);
    const both = [dirData(st, 0), dirData(st, 1)];
    const data = both[0].length >= both[1].length ? both[0] : both[1];
    if (!data.length) continue;
    if (['LIST', 'NLST', 'MLSD'].includes(t.verb)) { st.ftpListing = true; addFile({ source: 'FTP-DATA', name: `listing-${t.frame}.txt`, data, frame: st.firstFrame, stream: st.index, note: `${t.verb} ${t.name}`.trim() }); continue; }
    addFile({ source: 'FTP-DATA', name: (t.name || `ftp-${t.frame}`).split(/[\\/]/).pop(), data, frame: st.firstFrame, stream: st.index, note: up ? 'upload (STOR)' : 'download (RETR)', complete: !st.gaps.length && (st.finSeen[0] || st.finSeen[1]) });
  }

  // --- HTTP and SMB objects ---------------------------------------------------
  const st0 = (i) => tracker.tcp[i];
  const streamGapIn = (i, dir) => tracker.tcp[i].gaps.some((g) => g.dir === dir);
  for (let hi = 0; hi < R.http.length; hi++) {
    const t = R.http[hi];
    if (t.res && t.res.body && t.res.body.length) addFile({ source: 'HTTP', name: httpObjectName(t, R.files.length), data: t.res.body, frame: t.res.frame, stream: t.stream, contentType: hdr(t.res.headers, 'content-type'), url: t.req ? `http://${t.req.host || t.server}${t.req.uri}` : '', host: t.req ? t.req.host : '', note: t.res.decodeError || (t.res.encoding ? `decoded ${t.res.encoding}` : ''), httpIndex: hi, complete: !t.res.truncated && !t.res.decodeError && !(t.res.untilClose && !(st0(t.stream).finSeen[1] || st0(t.stream).rst)) && !streamGapIn(t.stream, 1), expectedSize: t.res.encoding ? 0 : t.res.expectedSize });
    if (t.req && t.req.body && t.req.body.length) addFile({ source: 'HTTP', name: httpUploadName(t, R.files.length), data: t.req.body, frame: t.req.frame, stream: t.stream, contentType: hdr(t.req.headers, 'content-type'), url: `http://${t.req.host || t.server}${t.req.uri}`, host: t.req.host, note: `request body (${t.req.method})`, httpIndex: hi, complete: !t.req.truncated && !streamGapIn(t.stream, 0), expectedSize: t.req.expectedSize });
  }
  for (const s of R.smb) for (const c of s.carved) addFile({ source: 'SMB', name: c.name.split('\\').pop(), path: c.name, data: c.data, frame: c.frame, stream: s.stream, note: `${c.op}${c.complete ? '' : `, ${c.missing} byte(s) not captured`}${c.endOfFile && c.endOfFile !== c.data.length ? `, file size ${c.endOfFile}` : ''}`, complete: c.complete && (!c.endOfFile || c.endOfFile === c.data.length), expectedSize: c.endOfFile || 0 });

  function addFile(f) {
    if (f.data.length <= 4 * 1048576) {
      let pr = 0; const n = Math.min(f.data.length, 4096);
      for (let i = 0; i < n; i++) { const c = f.data[i]; if ((c >= 0x20 && c < 0x7f) || c === 9 || c === 10 || c === 13) pr++; }
      if (n && pr / n > 0.9 && redactBytesAsText(f.data).changed) f.sensitive = true;
    }
    let type = '';
    try { const id = identifyFile(f.data.subarray(0, 1 << 20), f.name); type = id.type || ''; f.typeId = id.id || ''; } catch { type = ''; }
    R.files.push({ index: R.files.length, ...f, size: f.data.length, ...hashes(f.data), type });
  }

  // --- summary tables --------------------------------------------------------
  const dur = (a, b) => (isFinite(a) && isFinite(b) ? b - a : 0);
  R.capture = {
    format: meta.format, variant: meta.variant, version: meta.version, sections: meta.sections, interfaces: meta.interfaces.map((i) => ({ id: i.id, linktype: i.linktype, linkName: i.linkName, snaplen: i.snaplen, tsResolution: i.tsResolution, name: i.name, description: i.description || '' })),
    hardware: meta.hardware, os: meta.os, application: meta.application, comments: meta.comments, decryptionSecrets: meta.secrets, nameResolutionRecords: meta.nameRecords,
    packets: count, bytes: totalBytes, firstTs: isFinite(first) ? first : null, lastTs: isFinite(last) ? last : null, duration: dur(first, last),
    linkTypes: Object.fromEntries(linkCounts), fileSize: bytes.length, parseMs: elapsedPass,
  };
  R.warnings.unshift(...meta.warnings);

  // hierarchy: add TCP app labels
  for (const st of tracker.tcp) {
    if (!st.pathCounts) continue;
    const label = st.app && !st.app.endsWith('?') ? st.app : null;
    if (!label || label === 'data') continue;
    for (const [p, n] of st.pathCounts) {
      const from = phs.get(p);
      if (!from) continue;
      // move the payload packets of this stream under the app label (bytes approximated by share)
      const share = Math.min(n, from.packets);
      const bytesShare = from.packets ? Math.round(from.bytes * share / from.packets) : 0;
      from.packets -= share; from.bytes -= bytesShare;
      const k = `${p}:${label}`;
      const to = phs.get(k);
      if (to) { to.packets += share; to.bytes += bytesShare; } else phs.set(k, { packets: share, bytes: bytesShare });
    }
  }
  R.hierarchy = buildHierarchy(phs);

  R.conversations.eth = [...ethConv.values()].map(convRow);
  R.conversations.ip = [...ipConv.values()].map(convRow).sort((a, b) => b.bytes - a.bytes);
  R.conversations.tcp = tracker.tcp.map((s) => ({ stream: s.index, a: `${ep(s.cip, s.cport)}`, b: `${ep(s.sip, s.sport)}`, packetsAB: s.packets[0], packetsBA: s.packets[1], bytesAB: s.wire[0], bytesBA: s.wire[1], packets: s.packets[0] + s.packets[1], bytes: s.wire[0] + s.wire[1], start: s.firstTs, duration: s.lastTs - s.firstTs, app: s.app }));
  R.conversations.udp = tracker.udp.map((s) => ({ flow: s.index, a: `${ep(s.cip, s.cport)}`, b: `${ep(s.sip, s.sport)}`, packetsAB: s.packets[0], packetsBA: s.packets[1], bytesAB: s.wire[0], bytesBA: s.wire[1], packets: s.packets[0] + s.packets[1], bytes: s.wire[0] + s.wire[1], start: s.firstTs, duration: s.lastTs - s.firstTs, app: s.app }));
  R.endpoints = [...endpoints.values()].sort((a, b) => b.bytes - a.bytes).map((e) => ({ ...e, private: isPrivateIp(e.address) }));
  R.ports = [...portStats.values()].sort((a, b) => b.packets - a.packets);
  R.streams = tracker.tcp.map((s) => ({
    index: s.index, client: `${ep(s.cip, s.cport)}`, server: `${ep(s.sip, s.sport)}`, app: s.app, packets: s.packets[0] + s.packets[1], payloadBytes: [s.bytes[0], s.bytes[1]], uniqueBytes: [s.dirs[0].total, s.dirs[1].total],
    start: s.firstTs, duration: s.lastTs - s.firstTs, firstFrame: s.firstFrame, lastFrame: s.lastFrame, handshake: s.synSeen && s.synAckSeen, closed: s.finSeen[0] || s.finSeen[1] ? 'FIN' : s.rst ? 'RST' : '',
    retransmissions: s.retrans, overlaps: s.overlaps, conflicts: s.conflicts.length, gaps: s.gaps.length, missingBytes: s.gaps.reduce((n, g) => n + g.bytes, 0), tunnel: s.tunnel,
  }));
  R.udpFlows = tracker.udp.map((s) => ({ index: s.index, client: `${ep(s.cip, s.cport)}`, server: `${ep(s.sip, s.sport)}`, app: s.app, packets: s.packets[0] + s.packets[1], payloadBytes: [s.bytes[0], s.bytes[1]], start: s.firstTs, duration: s.lastTs - s.firstTs, firstFrame: s.firstFrame, tunnel: s.tunnel }));
  R.wifi.aps = [...aps.values()].map((a) => ({ ...a, clients: [...a.clients] }));
  R.wifi.clients = [...clients.values()].map((c) => ({ ...c, probes: [...c.probes], bssids: [...c.bssids] }));
  R.wifi.eapol = [...eapol.values()].map((e) => ({ ...e, handshake: [1, 2, 3, 4].filter((n) => e.messages.some((m) => m.msg === n)) }));
  R.usb.devices = [...usbDevices.values()].map((u) => ({ ...u, transfers: Object.fromEntries(u.transfers), endpoints: [...u.endpoints] }));
  R.usb.hid = classifyHidEndpoints(usbHid, devHints).map((g) => ({ id: g.key, bus: g.bus, device: g.device, endpoint: g.endpoint, kind: g.kind, reports: g.events.length, lengths: g.lens, events: g.events }));
  if (btCounts.size) R.bluetooth = Object.fromEntries(btCounts);
  R.sctp = [...sctpAssoc.values()].map((a) => ({ ...a, chunks: Object.fromEntries(a.chunks) }));
  R.tunnels = [...tunnelCounts].map(([type, packets]) => ({ type, packets }));
  R.icmpEcho = [...icmpEcho.values()];

  R.findings = computeFindings(R, tracker, arpClaims);
  delete R.icmpEcho;
  for (const e of R.findings) e.frames = (e.frames || []).slice().sort((a, b) => a - b);
  Object.defineProperty(R, '_tracker', { value: tracker, enumerable: false });
  Object.defineProperty(R, '_pktFlow', { value: pktFlow, enumerable: false });
  Object.defineProperty(R, '_bytes', { value: bytes, enumerable: false });
  R.capture.totalMs = Date.now() - t0;
  return R;
}

function portStat(m, proto, port, len) {
  const k = `${proto}/${port}`;
  let e = m.get(k);
  if (!e) { e = { proto, port, packets: 0, bytes: 0 }; m.set(k, e); }
  e.packets++; e.bytes += len;
}

function convRow(c) {
  return { a: c.a, b: c.b, packetsAB: c.packetsAB, packetsBA: c.packetsBA, bytesAB: c.bytesAB, bytesBA: c.bytesBA, packets: c.packetsAB + c.packetsBA, bytes: c.bytesAB + c.bytesBA, start: c.start, duration: c.end - c.start };
}

function buildHierarchy(phs) {
  const root = new Map();
  for (const [path, v] of phs) {
    if (!v.packets) continue;
    let level = root;
    const parts = path.split(':');
    for (let i = 0; i < parts.length; i++) {
      let n = level.get(parts[i]);
      if (!n) { n = { name: parts[i], packets: 0, bytes: 0, children: new Map() }; level.set(parts[i], n); }
      n.packets += v.packets; n.bytes += v.bytes;
      level = n.children;
    }
  }
  const conv = (m) => [...m.values()].sort((a, b) => b.packets - a.packets).map((n) => ({ name: n.name, packets: n.packets, bytes: n.bytes, children: conv(n.children) }));
  return conv(root);
}

function entropyOf(p) {
  if (!p.length) return 0;
  const f = new Uint32Array(256);
  for (const x of p) f[x]++;
  let h = 0;
  for (const v of f) if (v) { const q = v / p.length; h -= q * Math.log2(q); }
  return h;
}

// Known echo payload layouts of common stacks:
//  Windows: "abcdefghijklmnopqrstuvw" repeated; Linux iputils / BSD / macOS ping: a 8- or 16-byte
//  timestamp followed by bytes equal to their offset (0x08.. or 0x10..) or simply incrementing;
//  busybox / embedded stacks and network gear: all-zero or a single repeated byte / 2-byte pattern
//  (Cisco 0xabcd); a bare 8/16-byte timestamp.
function standardPingPayload(p) {
  const n = p.length;
  if (n === 0 || n === 8 || n === 16) return true;
  const win = 'abcdefghijklmnopqrstuvw';
  let ok = true;
  for (let i = 0; i < n; i++) if (p[i] !== win.charCodeAt(i % 23)) { ok = false; break; }
  if (ok) return true;
  for (const k of [0, 8, 16, 24]) {
    if (n <= k) continue;
    let idx = true, incr = true;
    for (let i = k; i < n; i++) {
      if (p[i] !== (i & 0xff)) idx = false;
      if (i > k && ((p[i] - p[i - 1]) & 0xff) !== 1) incr = false;
      if (!idx && !incr) break;
    }
    if (idx || (incr && n - k >= 4)) return true;
  }
  ok = true;
  for (let i = 2; i < n; i++) if (p[i] !== p[i - 2]) { ok = false; break; }
  return ok;
}

function wifiRecord(w, pkt, aps, clients) {
  if (w.type === 0 && (w.subtype === 8 || w.subtype === 5) && w.bssid) {
    let a = aps.get(w.bssid);
    if (!a) { a = { bssid: w.bssid, ssid: w.ssid || '', hidden: !!w.ssidHidden, channel: w.channel || null, security: w.rsn ? 'WPA2/WPA3 (RSN)' : w.wpa ? 'WPA' : 'open or WEP', beacons: 0, probeResponses: 0, firstFrame: pkt.no, clients: new Set() }; aps.set(w.bssid, a); }
    if (w.subtype === 8) a.beacons++; else a.probeResponses++;
    if (!a.ssid && w.ssid && !w.ssidHidden) a.ssid = w.ssid;
  }
  let cl = null, bssid = null;
  if (w.type === 0 && w.subtype === 4) { cl = w.sa; }
  else if (w.type === 0 && [0, 2, 11].includes(w.subtype) && w.sa !== w.bssid) { cl = w.sa; bssid = w.bssid; }
  else if (w.type === 2 && w.bssid) { cl = w.sa === w.bssid ? w.da : w.sa; bssid = w.bssid; }
  if (cl && !/^(ff:ff:ff:ff:ff:ff|01:00:5e|33:33)/.test(cl)) {
    let c = clients.get(cl);
    if (!c) { c = { mac: cl, probes: new Set(), bssids: new Set(), frames: 0, firstFrame: pkt.no }; clients.set(cl, c); }
    c.frames++;
    if (w.type === 0 && w.subtype === 4 && w.ssid && !w.ssidHidden) c.probes.add(w.ssid);
    if (bssid) { c.bssids.add(bssid); const a = aps.get(bssid); if (a) a.clients.add(cl); }
  }
}

function usbRecord(u, pkt, devs, hid, hints, R) {
  R.usb.transfers++;
  const k = `${u.bus}.${u.device}`;
  let d = devs.get(k);
  if (!d) { d = { bus: u.bus, device: u.device, transfers: new Map(), endpoints: new Set(), firstFrame: pkt.no }; devs.set(k, d); }
  inc(d.transfers, u.xfer);
  d.endpoints.add(`${u.endpoint}${u.dirIn ? ' IN' : ' OUT'} ${u.xfer}`);
  if (u.xfer === 'control' && u.complete && u.data && u.data.length) {
    const desc = describeDescriptor(u.data);
    if (desc && desc.kind === 'device') { d.vendorId = desc.vendor; d.productId = desc.product; d.usbVersion = desc.usb; }
    if (desc && desc.kind === 'configuration') {
      d.interfaces = desc.interfaces;
      for (const i of desc.interfaces) if (i.cls === 3) { if (i.protocol === 1) hints.set(k, 'keyboard'); else if (i.protocol === 2 && !hints.has(k)) hints.set(k, 'mouse'); }
    }
  }
  if (u.xfer === 'interrupt' && u.dirIn && u.complete && u.data && u.data.length && u.data.length <= 64 && u.status === 0) {
    hid.push({ frame: pkt.no, ts: pkt.ts, bus: u.bus, device: u.device, endpoint: u.endpoint, data: u.data.slice() });
  }
}

// ---------------------------------------------------------------------------
// Expert findings. Each states its heuristic; severities are conservative.
// ---------------------------------------------------------------------------
export const FINDING_HEURISTICS = {
  portScan: 'one source opened TCP connection attempts to >= 15 distinct ports on one host (vertical) or to the same port on >= 15 hosts (horizontal), with most attempts not completing a handshake',
  beacon: '>= 6 connections (or DNS queries) from one client to the same server and port (or name), mean interval >= 5 s, coefficient of variation (stddev / mean) <= 0.10; any strictly periodic poller (NTP, update checks, monitoring, keep-alives) also matches, so this marks timing only, not maliciousness',
  dnsTunnel: `per base domain (public-suffix aware, reverse zones and .local excluded) all of: >= ${DNS_TUNNEL_THRESHOLDS.minQueries} queries, >= ${DNS_TUNNEL_THRESHOLDS.minUniqueSubdomains} unique subdomains, mean subdomain Shannon entropy >= ${DNS_TUNNEL_THRESHOLDS.minMeanEntropy} bits/char and mean subdomain length >= ${DNS_TUNNEL_THRESHOLDS.minMeanLength} chars; medium when TXT/NULL queries are >= ${DNS_TUNNEL_THRESHOLDS.txtNullShare * 100}% or a label reaches ${DNS_TUNNEL_THRESHOLDS.longLabel} chars, else low`,
  cleartextAuth: 'the protocol carried an authentication exchange without transport encryption (no TLS / STARTTLS observed before it)',
  certSelfSigned: 'server certificate subject equals issuer',
  certExpired: 'certificate validity period does not include the capture time',
  longConnection: 'TCP stream duration >= 3600 s',
  arpSpoof: 'one IPv4 address claimed by more than one MAC address in ARP replies or gratuitous ARP; or one MAC claiming >= 5 addresses',
  unusualPort: 'protocol identified by content on a port not normally used for it',
  icmpExfil: '>= 10 echo requests from one source to one destination whose payloads do not match standard ping patterns and are mostly unique, or average payload > 64 bytes with non-standard content',
  tcpConflict: 'retransmitted or overlapping TCP segment carried different bytes than the original (possible evasion or corruption)',
  fragOverlap: 'overlapping IP fragments with differing content',
  secrets: 'pcapng Decryption Secrets Block present',
  exeOverHttp: 'executable file (PE/ELF/Mach-O) transferred over cleartext HTTP',
  oldTls: 'server negotiated SSL 3.0, TLS 1.0 or TLS 1.1',
  krbRc4: 'Kerberos ticket or reply encrypted with RC4-HMAC (etype 23)',
};

const STD_PORTS = {
  http: new Set([80, 8080, 8000, 8008, 8888, 3128, 81, 591, 5985, 8081, 7547]),
  tls: new Set([443, 8443, 993, 995, 465, 636, 853, 989, 990, 5061, 3269, 6697, 8883, 5986, 4433, 9443, 10443, 8531, 5223, 3389]),
  ssh: new Set([22, 2222, 830]),
};

function firstPayloadFrame(s) { const c = s.chunks.find((x) => x.data && x.data.length); return c ? c.frame : s.firstFrame; }

function span(xs) { let a = Infinity, b = -Infinity; for (const x of xs) { if (x < a) a = x; if (x > b) b = x; } return xs.length ? b - a : 0; }

function stats(xs) {
  const n = xs.length; const mean = xs.reduce((a, b) => a + b, 0) / n;
  const sd = Math.sqrt(xs.reduce((a, b) => a + (b - mean) * (b - mean), 0) / n);
  return { n, mean, sd, cv: mean ? sd / mean : Infinity };
}

function computeFindings(R, tracker, arpClaims) {
  const F = [];
  const add = (f) => F.push(f);
  const H = FINDING_HEURISTICS;
  const capStart = R.capture.firstTs, capEnd = R.capture.lastTs;

  // port scans
  const byClient = new Map();
  for (const s of tracker.tcp) {
    if (!s.synSeen) continue;
    let m = byClient.get(s.cip); if (!m) { m = []; byClient.set(s.cip, m); } m.push(s);
  }
  for (const [cip, list] of byClient) {
    const byHost = new Map(), byPort = new Map();
    for (const s of list) {
      const failed = !s.synAckSeen || (s.rst && s.bytes[0] + s.bytes[1] === 0);
      const h = byHost.get(s.sip) || { ports: new Set(), failed: 0, frames: [], t: [] }; h.ports.add(s.sport); if (failed) h.failed++; h.frames.push(s.firstFrame); h.t.push(s.firstTs); byHost.set(s.sip, h);
      const p = byPort.get(s.sport) || { hosts: new Set(), failed: 0, frames: [], t: [] }; p.hosts.add(s.sip); if (failed) p.failed++; p.frames.push(s.firstFrame); p.t.push(s.firstTs); byPort.set(s.sport, p);
    }
    for (const [sip, h] of byHost) {
      if (h.ports.size >= 15 && h.failed >= h.frames.length / 2) add({ id: 'port_scan', title: `Vertical port scan: ${cip} -> ${sip}`, severity: 'medium', heuristic: H.portScan, evidence: `${h.ports.size} distinct ports, ${h.frames.length} attempts, ${h.failed} without completed handshake, over ${span(h.t).toFixed(1)} s`, frames: h.frames });
    }
    for (const [port, p] of byPort) {
      if (p.hosts.size >= 15 && p.failed >= p.frames.length / 2) add({ id: 'port_scan', title: `Horizontal scan: ${cip} -> port ${port} on ${p.hosts.size} hosts`, severity: 'medium', heuristic: H.portScan, evidence: `${p.hosts.size} hosts, ${p.failed} of ${p.frames.length} attempts without completed handshake, over ${span(p.t).toFixed(1)} s`, frames: p.frames });
    }
  }

  // beaconing: TCP connection starts
  const groups = new Map();
  for (const s of tracker.tcp) { const k = `${s.cip}|${s.sip}|${s.sport}`; let g = groups.get(k); if (!g) { g = []; groups.set(k, g); } g.push(s); }
  for (const [k, g] of groups) {
    if (g.length < 6) continue;
    const ts = g.map((s) => s.firstTs).sort((a, b) => a - b);
    const iv = []; for (let i = 1; i < ts.length; i++) iv.push(ts[i] - ts[i - 1]);
    const st = stats(iv);
    if (st.mean >= 5 && st.cv <= 0.10) {
      const [c, s, p] = k.split('|');
      add({ id: 'beacon', title: `Periodic connections ${c} -> ${s}:${p}`, severity: 'low', heuristic: H.beacon, evidence: `${g.length} connections, mean interval ${st.mean.toFixed(2)} s, stddev ${st.sd.toFixed(2)} s, CV ${st.cv.toFixed(3)}`, frames: g.map((x) => x.firstFrame) });
    }
  }
  // beaconing: DNS queries per (src, name)
  const dq = new Map();
  for (const m of R.dns) if (!m.qr && m.questions.length && m.proto === 'DNS') { const k = `${m.src}|${m.questions[0].name.toLowerCase()}`; let g = dq.get(k); if (!g) { g = []; dq.set(k, g); } g.push(m); }
  for (const [k, g] of dq) {
    if (g.length < 6) continue;
    const ts = g.map((m) => m.ts).sort((a, b) => a - b);
    const iv = []; for (let i = 1; i < ts.length; i++) iv.push(ts[i] - ts[i - 1]);
    const st = stats(iv);
    if (st.mean >= 5 && st.cv <= 0.10) {
      const [src, name] = k.split('|');
      add({ id: 'beacon', title: `Periodic DNS queries ${src} -> ${name}`, severity: 'low', heuristic: H.beacon, evidence: `${g.length} queries, mean interval ${st.mean.toFixed(2)} s, stddev ${st.sd.toFixed(2)} s, CV ${st.cv.toFixed(3)}`, frames: g.map((m) => m.frame) });
    }
  }

  // DNS tunnelling
  const T = DNS_TUNNEL_THRESHOLDS;
  const perDomain = new Map();
  for (const m of R.dns) {
    if (m.qr || m.proto !== 'DNS' || m.malformed) continue;
    for (const q of m.questions) {
      const name = q.name.toLowerCase().replace(/\.$/, '');
      if (isReverseZone(name) || name.endsWith('.local')) continue;
      const bd = baseDomain(name);
      let e = perDomain.get(bd);
      if (!e) { e = { subs: new Set(), queries: 0, txt: 0, entSum: 0, lenSum: 0, withSub: 0, longLabel: 0, frames: [] }; perDomain.set(bd, e); }
      e.queries++;
      const sub = name.endsWith('.' + bd) ? name.slice(0, name.length - bd.length - 1) : '';
      if (sub) {
        e.subs.add(sub); e.withSub++;
        const flat = sub.replace(/\./g, '');
        e.entSum += shannon(flat); e.lenSum += flat.length;
        for (const l of sub.split('.')) if (l.length >= T.longLabel) { e.longLabel++; break; }
      }
      if (q.type === 16 || q.type === 10) e.txt++;
      e.frames.push(m.frame);
    }
  }
  for (const [bd, e] of perDomain) {
    const meanEnt = e.withSub ? e.entSum / e.withSub : 0, meanLen = e.withSub ? e.lenSum / e.withSub : 0;
    if (e.queries < T.minQueries || e.subs.size < T.minUniqueSubdomains || meanEnt < T.minMeanEntropy || meanLen < T.minMeanLength) continue;
    const txtShare = e.txt / e.queries;
    const strong = txtShare >= T.txtNullShare || e.longLabel > 0;
    add({ id: 'dns_tunnel', title: `DNS tunnelling indicators for ${bd}`, severity: strong ? 'medium' : 'low', heuristic: H.dnsTunnel,
      evidence: `${e.queries} queries, ${e.subs.size} unique subdomains, mean subdomain length ${meanLen.toFixed(1)} chars, mean entropy ${meanEnt.toFixed(2)} bits/char, TXT/NULL share ${(100 * txtShare).toFixed(0)}%, ${e.longLabel} queries with a label >= ${T.longLabel} chars`, frames: e.frames });
  }

  // cleartext authentication (fact only)
  for (const c of R.cleartextAuth) add({ id: 'cleartext_auth', title: `Authentication sent without encryption: ${c.protocol}`, severity: 'medium', heuristic: H.cleartextAuth, evidence: `${c.method}, client ${c.client}, server ${c.server}`, frames: c.frames });
  for (const s of R.snmp) if (s.communityBased) { /* aggregated below */ }
  const snmpPairs = new Map();
  for (const s of R.snmp) if (s.communityBased) { const k = `${s.src}>${s.dst}`; let e = snmpPairs.get(k); if (!e) { e = { s, frames: [] }; snmpPairs.set(k, e); } e.frames.push(s.frame); }
  for (const [, e] of snmpPairs) add({ id: 'cleartext_auth', title: `Authentication sent without encryption: SNMP ${e.s.version}`, severity: 'medium', heuristic: H.cleartextAuth, evidence: `community-based SNMP (community string in cleartext; value not shown), ${e.s.src} -> ${ep(e.s.dst, e.s.dport)}, ${e.frames.length} packet(s)`, frames: e.frames });

  // certificates
  for (const t of R.tls) {
    for (const [i, c] of (t.certificates || []).entries()) {
      if (i === 0 && c.selfSigned) add({ id: 'cert_self_signed', title: `Self-signed certificate from ${t.server}`, severity: 'low', heuristic: H.certSelfSigned, evidence: `subject ${c.subject}${t.sni ? `, SNI ${t.sni}` : ''}, SHA-1 ${c.sha1}`, frames: [t.certFrame || t.frame] });
      if (capStart && c.notAfterMs !== null && c.notBeforeMs !== null && (capStart * 1000 > c.notAfterMs || capEnd * 1000 < c.notBeforeMs)) add({ id: 'cert_expired', title: `Certificate outside its validity period from ${t.server}`, severity: 'low', heuristic: H.certExpired, evidence: `${c.subject}: valid ${c.notBefore} to ${c.notAfter}; capture ${new Date(capStart * 1000).toISOString()}`, frames: [t.certFrame || t.frame] });
    }
    if (t.versionCode && t.versionCode <= 0x0302) add({ id: 'old_tls', title: `Legacy protocol version ${t.version} negotiated with ${t.server}`, severity: 'low', heuristic: H.oldTls, evidence: `${t.version}, cipher ${t.cipher}`, frames: [t.serverHelloFrame || t.frame] });
  }

  // long connections
  for (const s of tracker.tcp) if (s.lastTs - s.firstTs >= 3600) add({ id: 'long_connection', title: `Long TCP connection ${ep(s.cip, s.cport)} -> ${ep(s.sip, s.sport)}`, severity: 'info', heuristic: H.longConnection, evidence: `${((s.lastTs - s.firstTs) / 3600).toFixed(2)} h, ${s.packets[0] + s.packets[1]} packets, ${s.bytes[0] + s.bytes[1]} payload bytes, protocol ${s.app || 'unknown'}`, frames: [s.firstFrame, s.lastFrame] });

  // ARP
  const macIps = new Map();
  for (const [ip, macs] of arpClaims) {
    if (macs.size > 1) add({ id: 'arp_spoof', title: `IP ${ip} claimed by ${macs.size} MAC addresses`, severity: 'medium', heuristic: H.arpSpoof, evidence: [...macs].map(([m, f]) => `${m} (${f.length} packet(s))`).join(', ') + '; benign causes include failover/VRRP and DHCP reassignment', frames: [...macs.values()].flat() });
    for (const [mac, f] of macs) { let e = macIps.get(mac); if (!e) { e = { ips: new Set(), frames: [] }; macIps.set(mac, e); } e.ips.add(ip); e.frames.push(...f); }
  }
  for (const [mac, e] of macIps) if (e.ips.size >= 5) add({ id: 'arp_spoof', title: `MAC ${mac} claimed ${e.ips.size} IP addresses`, severity: 'low', heuristic: H.arpSpoof, evidence: `${[...e.ips].join(', ')}; benign causes include proxy ARP on routers`, frames: e.frames });

  // unusual ports
  for (const s of tracker.tcp) {
    const app = s.app;
    if ((app === 'http' && !STD_PORTS.http.has(s.sport)) || (app === 'tls' && !STD_PORTS.tls.has(s.sport)) || (app === 'ssh' && !STD_PORTS.ssh.has(s.sport))) add({ id: 'unusual_port', title: `${app.toUpperCase()} on port ${s.sport}`, severity: 'low', heuristic: H.unusualPort, evidence: `stream ${s.index}: ${ep(s.cip, s.cport)} -> ${ep(s.sip, s.sport)}`, frames: [firstPayloadFrame(s)] });
    else if (s.sport === 443 && app && !['tls', 'tls?', 'http'].includes(app) && s.bytes[0] + s.bytes[1] > 0 && !s.upgraded) add({ id: 'unusual_port', title: `Non-TLS traffic on port 443 (${app})`, severity: 'low', heuristic: H.unusualPort, evidence: `stream ${s.index}: ${ep(s.cip, s.cport)} -> ${ep(s.sip, s.sport)}`, frames: [s.firstFrame] });
    else if (s.sport === 80 && app === 'tls') add({ id: 'unusual_port', title: 'TLS on port 80', severity: 'low', heuristic: H.unusualPort, evidence: `stream ${s.index}: ${ep(s.cip, s.cport)} -> ${ep(s.sip, s.sport)}`, frames: [s.firstFrame] });
  }

  // ICMP exfil
  for (const e of R.icmpEcho || []) {
    const nonStd = e.count - e.standard;
    const avg = e.count ? e.bytes / e.count : 0;
    const uniqueRatio = e.payloads.size / e.count;
    if (e.count >= 10 && nonStd >= e.count * 0.8 && (uniqueRatio > 0.5 || avg > 64)) {
      add({ id: 'icmp_exfil', title: `ICMP payload anomaly ${e.src} -> ${e.dst}`, severity: 'low', heuristic: H.icmpExfil, evidence: `${e.count} echo requests, ${nonStd} with non-standard payload, ${e.payloads.size} distinct payloads, average ${avg.toFixed(0)} bytes, max ${e.maxLen}, ${e.printable} mostly printable, mean entropy ${(e.entropySum / e.count).toFixed(2)} bits/byte`, frames: e.frames });
    }
  }

  // TCP conflicts and fragment overlaps
  for (const s of tracker.tcp) if (s.conflicts.length) add({ id: 'tcp_conflict', title: `Conflicting TCP retransmission data in stream ${s.index}`, severity: 'low', heuristic: H.tcpConflict, evidence: `${s.conflicts.length} segment(s) differ from the originally delivered bytes; reassembly keeps the first copy`, frames: s.conflicts.map((c) => c.frame) });

  const fo = (R.fragOverlaps || []).filter((x) => x.differs);
  if (fo.length) add({ id: 'frag_overlap', title: 'Overlapping IP fragments with differing content', severity: 'low', heuristic: H.fragOverlap, evidence: `${fo.length} overlapping fragment(s) differ; reassembly keeps the first copy`, frames: fo.map((x) => x.frame) });

  // embedded secrets
  for (const s of R.capture.decryptionSecrets || []) add({ id: 'decryption_secrets', title: `Capture embeds decryption secrets (${s.type})`, severity: 'info', heuristic: H.secrets, evidence: `${s.length} byte(s) at file offset ${s.offset}; contents not shown`, frames: [] });

  // executables over HTTP
  for (const f of R.files) if (f.source === 'HTTP' && /^(pe|pe_dll|pe_dotnet|elf|macho|macho_fat)/.test(f.typeId || '')) add({ id: 'exe_over_http', title: `Executable transferred over HTTP: ${f.name}`, severity: 'low', heuristic: H.exeOverHttp, evidence: `${f.type}, ${f.size} bytes, SHA-256 ${f.sha256}${f.url ? `, ${f.url}` : ''}`, frames: [f.frame] });

  // Kerberos RC4
  const rc4 = R.kerberos.filter((k) => k.ticketEtype === 23 || k.encPartEtype === 23);
  if (rc4.length) add({ id: 'kerberos_rc4', title: 'Kerberos RC4-HMAC encryption in use', severity: 'info', heuristic: H.krbRc4, evidence: `${rc4.length} reply message(s) using ${etypeName(23)}`, frames: rc4.map((k) => k.frame) });

  return F;
}

export { isPrivateIp, IP_PROTOS };
