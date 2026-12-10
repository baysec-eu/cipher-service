// Small display-filter language and the second pass that applies it.
//   fields : frame.number frame.len ip.addr ip.src ip.dst ip.proto ip.ttl eth.addr eth.src eth.dst vlan.id
//            tcp.port tcp.srcport tcp.dstport tcp.stream tcp.len tcp.flags udp.port udp.srcport udp.dstport
//            udp.stream icmp.type dns.qry.name http.host http.request.uri tls.sni
//   protos : eth vlan arp ip ipv6 tcp udp icmp icmpv6 sctp gre mpls pppoe wlan usb eapol dns mdns llmnr nbns
//            http http2 tls quic ssh dhcp smb kerberos ldap ftp ftp-data smtp pop3 imap telnet snmp ntp sip tftp
//            modbus s7comm dnp3 tunnel vxlan geneve teredo
//   ops    : == != > < >= <= (also eq ne gt lt ge le) contains matches in {a b c..d}
//   logic  : and or not && || ! ( )
import { readCapture } from './pcapReader.js';
import { decodePacket, newDecodeContext, tcpFlagStr } from './pcapDecode.js';

export function tokenize(s) {
  const out = [];
  let i = 0;
  while (i < s.length) {
    const c = s[i];
    if (/\s/.test(c)) { i++; continue; }
    if (c === '(' || c === ')' || c === '{' || c === '}') { out.push({ t: c, pos: i }); i++; continue; }
    const two = s.slice(i, i + 2);
    if (['==', '!=', '>=', '<=', '&&', '||'].includes(two)) { out.push({ t: 'op', v: two, pos: i }); i += 2; continue; }
    if (c === '>' || c === '<') { out.push({ t: 'op', v: c, pos: i }); i++; continue; }
    if (c === '!') { out.push({ t: 'not', pos: i }); i++; continue; }
    if (c === '"') {
      let j = i + 1, v = '';
      while (j < s.length && s[j] !== '"') { if (s[j] === '\\' && j + 1 < s.length) { v += s[j + 1]; j += 2; } else v += s[j++]; }
      if (j >= s.length) throw new Error(`unterminated string starting at position ${i}`);
      out.push({ t: 'str', v, pos: i }); i = j + 1; continue;
    }
    const m = s.slice(i).match(/^[A-Za-z0-9_.:/\-]+/);
    if (!m) throw new Error(`unexpected character "${c}" at position ${i}`);
    const w = m[0];
    const pos = i;
    // ranges like 10..20 are kept as one word
    i += w.length;
    const lw = w.toLowerCase();
    if (lw === 'and') out.push({ t: 'op', v: '&&', pos });
    else if (lw === 'or') out.push({ t: 'op', v: '||', pos });
    else if (lw === 'not') out.push({ t: 'not', pos });
    else if (['eq', 'ne', 'gt', 'lt', 'ge', 'le'].includes(lw)) out.push({ t: 'op', v: { eq: '==', ne: '!=', gt: '>', lt: '<', ge: '>=', le: '<=' }[lw], pos });
    else if (lw === 'contains' || lw === 'matches' || lw === 'in') out.push({ t: 'op', v: lw, pos });
    else out.push({ t: 'word', v: w, pos });
  }
  return out;
}

export function parseFilter(s) {
  const toks = tokenize(s);
  let p = 0;
  const peek = () => toks[p];
  const next = () => toks[p++];
  function orE() {
    let l = andE();
    while (peek() && peek().t === 'op' && peek().v === '||') { next(); l = { k: 'or', l, r: andE() }; }
    return l;
  }
  function andE() {
    let l = notE();
    while (peek() && peek().t === 'op' && peek().v === '&&') { next(); l = { k: 'and', l, r: notE() }; }
    return l;
  }
  function notE() {
    if (peek() && peek().t === 'not') { next(); return { k: 'not', e: notE() }; }
    return prim();
  }
  function prim() {
    const t = next();
    if (!t) throw new Error('unexpected end of filter');
    if (t.t === '(') { const e = orE(); const c = next(); if (!c || c.t !== ')') throw new Error('missing ")"'); return e; }
    if (t.t !== 'word') throw new Error(`expected a field or protocol name at position ${t.pos}, found ${t.t === 'op' ? t.v : t.t}`);
    const field = t.v.toLowerCase();
    if (!KNOWN_FIELDS.has(field) && !PROTOS.has(field)) throw new Error(`unknown field or protocol "${t.v}" at position ${t.pos}`);
    const o = peek();
    if (o && o.t === 'op' && !['&&', '||'].includes(o.v)) {
      next();
      if (o.v === 'in') {
        const b = next();
        if (!b || b.t !== '{') throw new Error('"in" needs a set like {1 2 10..20}');
        const items = [];
        for (;;) {
          const x = next();
          if (!x) throw new Error('missing "}"');
          if (x.t === '}') break;
          if (x.t !== 'word' && x.t !== 'str') throw new Error('bad set member');
          const r = x.v.match(/^(\d+)(?:\.\.|-)(\d+)$/);
          if (r && +r[1] > +r[2]) throw new Error(`range ${x.v} at position ${x.pos} runs backwards`);
          if (!r) validateValue(field, x.v, x.pos, '==');
          items.push(r ? { lo: +r[1], hi: +r[2] } : { v: x.v });
        }
        return { k: 'in', field, items };
      }
      const v = next();
      if (!v || (v.t !== 'word' && v.t !== 'str')) throw new Error(`missing value after ${o.v} at position ${o.pos}`);
      if (o.v !== 'contains' && o.v !== 'matches') validateValue(field, v.v, v.pos, o.v);
      if (o.v === 'matches') { try { return { k: 'cmp', field, op: o.v, value: v.v, re: new RegExp(v.v, 'i') }; } catch (e) { throw new Error(`bad regular expression: ${e.message}`); } }
      return { k: 'cmp', field, op: o.v, value: v.v };
    }
    return { k: 'has', field };
  }
  const e = orE();
  if (p < toks.length) throw new Error(`unexpected "${toks[p].v || toks[p].t}" at position ${toks[p].pos}`);
  return e;
}

const PORT_FIELDS = new Set(['tcp.port', 'tcp.srcport', 'tcp.dstport', 'udp.port', 'udp.srcport', 'udp.dstport']);
const NUM_FIELDS = new Set(['frame.number', 'frame.len', 'frame.cap_len', 'ip.proto', 'ip.ttl', 'tcp.stream', 'udp.stream', 'tcp.len', 'tcp.flags', 'tcp.flags.syn', 'tcp.flags.ack', 'tcp.flags.fin', 'tcp.flags.reset', 'vlan.id', 'icmp.type', 'http.response.code']);
function validateValue(field, v, pos, op) {
  const bad = (what) => { throw new Error(`invalid value "${v}" for ${field} at position ${pos}: expected ${what}`); };
  if (PORT_FIELDS.has(field)) { if (!/^(\d+|0x[0-9a-f]+)$/i.test(v) || Number(v) > 65535) bad('a port number 0-65535'); return; }
  if (NUM_FIELDS.has(field)) { if (!/^(\d+|0x[0-9a-f]+)$/i.test(v)) bad('a number'); return; }
  if (/^ip\.(addr|src|dst)$/.test(field)) {
    const [a, pl, extra] = v.split('/');
    if (extra !== undefined || !ipToBig(a) || ipToBig(a).bits !== 32 || (pl !== undefined && (!/^\d+$/.test(pl) || +pl > 32))) bad('an IPv4 address or CIDR (prefix 0-32)');
    if (pl !== undefined && op !== '==' && op !== '!=') bad('a single address for ordering comparisons');
    return;
  }
  if (/^ipv6\.(addr|src|dst)$/.test(field)) {
    const [a, pl, extra] = v.split('/');
    if (extra !== undefined || !ipToBig(a) || ipToBig(a).bits !== 128 || (pl !== undefined && (!/^\d+$/.test(pl) || +pl > 128))) bad('an IPv6 address or CIDR (prefix 0-128)');
    return;
  }
  if (/^eth\.(addr|src|dst)$/.test(field)) { if (!/^([0-9a-f]{2}[:-]){5}[0-9a-f]{2}$/i.test(v)) bad('a MAC address like 02:00:5e:10:00:01'); }
}

export const PROTOS = new Set(['eth', 'vlan', 'arp', 'ip', 'ipv6', 'tcp', 'udp', 'icmp', 'icmpv6', 'sctp', 'gre', 'mpls', 'pppoe', 'pppoes', 'wlan', 'radiotap', 'usb', 'eapol', 'bluetooth', 'dns', 'mdns', 'llmnr', 'nbns', 'http', 'http2', 'tls', 'quic', 'ssh', 'dhcp', 'smb', 'kerberos', 'ldap', 'cldap', 'ftp', 'ftp-data', 'smtp', 'pop3', 'imap', 'telnet', 'snmp', 'ntp', 'sip', 'tftp', 'modbus', 's7comm', 'dnp3', 'tunnel', 'vxlan', 'geneve', 'teredo', 'fragment', 'ssdp', 'syslog', 'stun', 'esp', 'igmp', 'ospf']);
const KNOWN_FIELDS = new Set(['frame.number', 'frame.len', 'frame.cap_len', 'eth.addr', 'eth.src', 'eth.dst', 'vlan.id', 'ip.addr', 'ip.src', 'ip.dst', 'ip.proto', 'ip.ttl', 'ipv6.addr', 'ipv6.src', 'ipv6.dst', 'tcp.port', 'tcp.srcport', 'tcp.dstport', 'tcp.stream', 'tcp.len', 'tcp.flags', 'tcp.flags.syn', 'tcp.flags.ack', 'tcp.flags.fin', 'tcp.flags.reset', 'udp.port', 'udp.srcport', 'udp.dstport', 'udp.stream', 'icmp.type', 'dns.qry.name', 'http.host', 'http.request.uri', 'http.request.method', 'http.response.code', 'tls.sni']);

function ipToBig(s) {
  if (s.includes(':')) {
    let [h, t] = s.split('::');
    const hp = h ? h.split(':') : [], tp = t !== undefined ? (t ? t.split(':') : []) : [];
    const fill = s.includes('::') ? 8 - hp.length - tp.length : 0;
    const g = [...hp, ...new Array(fill).fill('0'), ...tp];
    if (g.length !== 8) return null;
    let v = 0n; for (const x of g) { const n = parseInt(x || '0', 16); if (isNaN(n)) return null; v = (v << 16n) | BigInt(n); }
    return { v, bits: 128 };
  }
  const p = s.split('.');
  if (p.length !== 4 || p.some((x) => !/^\d+$/.test(x) || +x > 255)) return null;
  return { v: BigInt(((+p[0] << 24) | (+p[1] << 16) | (+p[2] << 8) | +p[3]) >>> 0), bits: 32 };
}
function ipMatch(addr, value) {
  if (!addr) return false;
  const [net, plen] = value.split('/');
  const a = ipToBig(addr), n = ipToBig(net);
  if (!a || !n) return addr.toLowerCase() === value.toLowerCase();
  if (a.bits !== n.bits) return false;
  if (plen === undefined) return a.v === n.v;
  const bits = BigInt(a.bits), pl = BigInt(Math.min(+plen, a.bits));
  const mask = pl === 0n ? 0n : ((1n << pl) - 1n) << (bits - pl);
  return (a.v & mask) === (n.v & mask);
}

function values(field, f) {
  switch (field) {
    case 'ip.addr': return f.ipver === 4 ? [f.src, f.dst] : [];
    case 'ip.src': return f.ipver === 4 ? [f.src] : [];
    case 'ip.dst': return f.ipver === 4 ? [f.dst] : [];
    case 'ipv6.addr': return f.ipver === 6 ? [f.src, f.dst] : [];
    case 'ipv6.src': return f.ipver === 6 ? [f.src] : [];
    case 'ipv6.dst': return f.ipver === 6 ? [f.dst] : [];
    case 'eth.addr': return [f.ethSrc, f.ethDst].filter(Boolean);
    case 'eth.src': return f.ethSrc ? [f.ethSrc] : [];
    case 'eth.dst': return f.ethDst ? [f.ethDst] : [];
    case 'tcp.port': return f.l4 === 'tcp' ? [f.sport, f.dport] : [];
    case 'tcp.srcport': return f.l4 === 'tcp' ? [f.sport] : [];
    case 'tcp.dstport': return f.l4 === 'tcp' ? [f.dport] : [];
    case 'udp.port': return f.l4 === 'udp' ? [f.sport, f.dport] : [];
    case 'udp.srcport': return f.l4 === 'udp' ? [f.sport] : [];
    case 'udp.dstport': return f.l4 === 'udp' ? [f.dport] : [];
    case 'tcp.stream': return f.l4 === 'tcp' && f.stream >= 0 ? [f.stream] : [];
    case 'udp.stream': return f.l4 === 'udp' && f.stream >= 0 ? [f.stream] : [];
    case 'tcp.len': return f.l4 === 'tcp' ? [f.tcpLen] : [];
    case 'tcp.flags': return f.l4 === 'tcp' ? [f.tcpFlags] : [];
    case 'tcp.flags.syn': return f.l4 === 'tcp' ? [(f.tcpFlags >> 1) & 1] : [];
    case 'tcp.flags.ack': return f.l4 === 'tcp' ? [(f.tcpFlags >> 4) & 1] : [];
    case 'tcp.flags.fin': return f.l4 === 'tcp' ? [f.tcpFlags & 1] : [];
    case 'tcp.flags.reset': return f.l4 === 'tcp' ? [(f.tcpFlags >> 2) & 1] : [];
    case 'frame.number': return [f.no];
    case 'frame.len': return [f.len];
    case 'frame.cap_len': return [f.caplen];
    case 'ip.proto': return f.ipver === 4 && f.proto !== undefined ? [f.proto] : [];
    case 'ip.ttl': return f.ipver === 4 && f.ttl !== undefined ? [f.ttl] : [];
    case 'vlan.id': return f.vlan || [];
    case 'icmp.type': return f.icmpType !== undefined ? [f.icmpType] : [];
    default: return f.extra[field] || [];
  }
}

function cmp(a, op, b, field) {
  const isIp = /^(ip|ipv6)\./.test(field);
  if (isIp && (op === '==' || op === '!=')) { const m = ipMatch(String(a), b); return op === '==' ? m : !m; }
  if (/^eth\./.test(field)) { const m = String(a).toLowerCase() === String(b).toLowerCase().replace(/-/g, ':'); return op === '==' ? m : op === '!=' ? !m : false; }
  if (op === 'contains') return String(a).toLowerCase().includes(String(b).toLowerCase());
  const na = typeof a === 'number' ? a : Number(a), nb = /^0x[0-9a-f]+$/i.test(b) ? parseInt(b, 16) : Number(b);
  if (typeof a === 'number' && !isNaN(nb)) {
    switch (op) { case '==': return na === nb; case '!=': return na !== nb; case '>': return na > nb; case '<': return na < nb; case '>=': return na >= nb; case '<=': return na <= nb; default: return false; }
  }
  const sa = String(a).toLowerCase(), sb = String(b).toLowerCase();
  switch (op) { case '==': return sa === sb; case '!=': return sa !== sb; case '>': return sa > sb; case '<': return sa < sb; case '>=': return sa >= sb; case '<=': return sa <= sb; default: return false; }
}

export function evalFilter(e, f) {
  switch (e.k) {
    case 'or': return evalFilter(e.l, f) || evalFilter(e.r, f);
    case 'and': return evalFilter(e.l, f) && evalFilter(e.r, f);
    case 'not': return !evalFilter(e.e, f);
    case 'has': return PROTOS.has(e.field) && !KNOWN_FIELDS.has(e.field) ? f.protos.has(e.field) : values(e.field, f).length > 0;
    case 'in': return values(e.field, f).some((v) => e.items.some((it) => (it.lo !== undefined ? Number(v) >= it.lo && Number(v) <= it.hi : cmp(v, '==', it.v, e.field))));
    case 'cmp': {
      const vs = values(e.field, f);
      if (e.op === 'matches') return vs.some((v) => e.re.test(String(v)));
      if (e.op === '!=') return vs.length > 0 && vs.every((v) => cmp(v, '!=', e.value, e.field));
      return vs.some((v) => cmp(v, e.op, e.value, e.field));
    }
    default: return false;
  }
}

// apps whose frames are labelled from parsed PDUs (the frame completing each message)
const PRECISE = new Set(['http', 'dns', 'smb', 'kerberos', 'ldap']);

// Frame-indexed lookups built from the analysis (app labels, names, info strings).
export function buildFrameIndex(R) {
  const appFrames = new Map();
  const extra = new Map();
  const info = new Map();
  const add = (frame, proto) => { let s = appFrames.get(frame); if (!s) { s = new Set(); appFrames.set(frame, s); } s.add(proto); };
  const ex = (frame, field, v) => { let o = extra.get(frame); if (!o) { o = {}; extra.set(frame, o); } (o[field] || (o[field] = [])).push(v); };
  for (const s of R.smb) for (const e of s.events) add(e.frame, 'smb');
  for (const x of R.kerberos) if (x.transport === 'tcp') add(x.frame, 'kerberos');
  for (const x of R.ldap) if (x.transport === 'tcp') add(x.frame, 'ldap');
  for (const m of R.dns) {
    add(m.frame, m.proto.toLowerCase());
    for (const q of m.questions) ex(m.frame, 'dns.qry.name', q.name);
    const q = m.questions[0];
    info.set(m.frame, `${m.proto} ${m.qr ? 'response' : 'query'} 0x${m.id.toString(16).padStart(4, '0')}${q ? ` ${q.typeName} ${q.name}` : ''}${m.qr ? ' ' + m.answers.map((a) => `${a.typeName} ${a.data}`).join(' ') : ''}`);
  }
  for (const t of R.http) {
    if (t.req) { add(t.req.frame, 'http'); ex(t.req.frame, 'http.host', t.req.host); ex(t.req.frame, 'http.request.uri', t.req.uri); ex(t.req.frame, 'http.request.method', t.req.method); info.set(t.req.frame, `${t.req.method} ${t.req.uri} HTTP/${t.req.version.replace('HTTP/', '')}`); }
    if (t.res) { add(t.res.frame, 'http'); ex(t.res.frame, 'http.response.code', t.res.status); info.set(t.res.frame, `HTTP/${t.res.version} ${t.res.status} ${t.res.reason}`); }
  }
  for (const t of R.tls) if (t.sni) ex(t.frame, 'tls.sni', t.sni);
  for (const x of R.dhcp) { add(x.frame, 'dhcp'); info.set(x.frame, `DHCP ${x.type || ''} xid 0x${x.xid}${x.hostname ? ` host ${x.hostname}` : ''}`); }
  for (const x of R.snmp) { add(x.frame, 'snmp'); info.set(x.frame, `SNMP ${x.version} ${x.pdu || ''}`); }
  for (const x of R.ntp) { add(x.frame, 'ntp'); info.set(x.frame, `NTP v${x.version} ${x.mode}`); }
  for (const x of R.sip) { add(x.frame, 'sip'); info.set(x.frame, x.method ? `SIP ${x.method} ${x.uri}` : `SIP ${x.status} ${x.reason}`); }
  for (const x of R.kerberos) if (x.transport === 'udp') { add(x.frame, 'kerberos'); info.set(x.frame, `Kerberos ${x.type}${x.error ? ' ' + x.error : ''}`); }
  for (const x of R.ldap) if (x.transport === 'udp') { add(x.frame, 'cldap'); add(x.frame, 'ldap'); }
  for (const x of R.arp) info.set(x.frame, x.op === 'request' ? `Who has ${x.targetIp}? Tell ${x.senderIp}` : x.op === 'reply' ? `${x.senderIp} is at ${x.senderMac}` : `ARP ${x.op}`);
  for (const x of R.icmp) if (x.echo) info.set(x.frame, `Echo (ping) ${x.echo} id=0x${(x.id || 0).toString(16).padStart(4, '0')} seq=${x.seq} len=${x.len}`);
  for (const q of R.quic) for (const f of q.helloFrames || []) { if (q.sni) ex(f, 'tls.sni', q.sni); info.set(f, `QUIC Initial ClientHello${q.sni ? ` SNI=${q.sni}` : ''}`); }
  return { appFrames, extra, info };
}

// Second pass. cb(pkt, fields, decoded) for every matching packet.
export function filterPackets(R, expr, cb) {
  const tracker = R._tracker, pktFlow = R._pktFlow;
  const idx = buildFrameIndex(R);
  const ctx = newDecodeContext();
  let i = 0, matched = 0;
  readCapture(R._bytes, (pkt) => {
    const d = decodePacket(pkt, ctx);
    const flowId = pktFlow.get(i++);
    const ip = d.ip || d.outerIp;
    const f = {
      no: pkt.no, len: pkt.origlen, caplen: pkt.caplen, ipver: ip ? ip.ver : 0, src: ip ? ip.src : '', dst: ip ? ip.dst : '', proto: ip ? ip.proto : undefined, ttl: ip ? ip.ttl : undefined,
      ethSrc: d.eth ? d.eth.src : '', ethDst: d.eth ? d.eth.dst : '', vlan: d.vlan, l4: d.l4, sport: d.sport, dport: d.dport,
      tcpLen: d.tcp ? d.tcp.payload.length : 0, tcpFlags: d.tcp ? d.tcp.flags : 0, icmpType: d.icmp ? d.icmp.type : undefined,
      stream: flowId >= 0 ? flowId : flowId <= -2 ? -flowId - 2 : -1, protos: new Set(), extra: idx.extra.get(pkt.no) || {},
    };
    for (const l of d.layers) f.protos.add(l === 'pppoes' ? 'pppoe' : l);
    if (d.tunnel) { f.protos.add('tunnel'); f.protos.add(d.tunnel.toLowerCase().replace(/[^a-z0-9]/g, '')); }
    if (d.ip && d.ip.ver === 6) f.protos.add('ipv6');
    let app = '';
    if (d.l4 === 'tcp' && flowId >= 0) {
      const st = tracker.tcp[flowId];
      const a = st && st.app ? st.app.replace(/\?$/, '') : '';
      if (a && a !== 'data' && d.tcp.payload.length) { app = a; if (!PRECISE.has(a)) f.protos.add(a); }
    } else if (d.l4 === 'udp' && flowId <= -2) {
      const fl = tracker.udp[-flowId - 2];
      if (fl && fl.app) { app = fl.app; f.protos.add(fl.app); }
    }
    const extraProtos = idx.appFrames.get(pkt.no);
    if (extraProtos) for (const p of extraProtos) f.protos.add(p);
    if (app && PRECISE.has(app) && !f.protos.has(app)) app = '';
    if (!expr || evalFilter(expr, f)) {
      matched++;
      cb(pkt, f, d, app, idx.info.get(pkt.no));
    }
  });
  return matched;
}

export function infoLine(d, f, app, info) {
  if (info) return info;
  if (d.tcp) return `${d.sport} -> ${d.dport} [${tcpFlagStr(d.tcp.flags)}] Seq=${d.tcp.seq} Ack=${d.tcp.ack} Win=${d.tcp.win} Len=${d.tcp.payload.length}`;
  if (d.udp) return `${d.sport} -> ${d.dport} Len=${d.udp.payload.length}`;
  if (d.icmp) return `type ${d.icmp.type} code ${d.icmp.code}`;
  if (d.wlan) return `${d.wlan.kind}${d.wlan.ssid !== undefined ? ` SSID=${d.wlan.ssid}` : ''}`;
  if (d.eapol) return `EAPOL${d.eapol.msg ? ` key message ${d.eapol.msg} of 4` : ''}`;
  if (d.usb) return `URB ${d.usb.urbType === 'C' ? 'COMPLETE' : 'SUBMIT'} ${d.usb.xfer} ${d.usb.dirIn ? 'in' : 'out'} dev ${d.usb.bus}.${d.usb.device} ep ${d.usb.endpoint} len ${d.usb.data ? d.usb.data.length : 0}`;
  if (d.bt) return `${d.bt.type}`;
  if (d.sctp) return `${d.sport} -> ${d.dport} ${d.sctp.chunks.map((c) => c.type).join(',')}`;
  return d.layers.join(':');
}

export function protoLabel(d, app) {
  if (app) return app.toUpperCase();
  for (let i = d.layers.length - 1; i >= 0; i--) if (!['fragment'].includes(d.layers[i])) return d.layers[i].toUpperCase();
  return '?';
}
