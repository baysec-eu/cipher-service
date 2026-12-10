// Per-packet decoding: link layers, IPv4/IPv6 (with fragment reassembly),
// tunnels one level deep, ARP, ICMP/ICMPv6, TCP, UDP, SCTP, 802.11, USB, BT HCI.
// decodePacket() returns a transient object; callers keep only what they need.

export const u16 = (b, o) => (b[o] << 8) | b[o + 1];
export const u32 = (b, o) => ((b[o] << 24) | (b[o + 1] << 16) | (b[o + 2] << 8) | b[o + 3]) >>> 0;
const u16le = (b, o) => b[o] | (b[o + 1] << 8);
const u32le = (b, o) => (b[o] | (b[o + 1] << 8) | (b[o + 2] << 16) | (b[o + 3] << 24)) >>> 0;

export const IP_PROTOS = { 0: 'HOPOPT', 1: 'ICMP', 2: 'IGMP', 4: 'IPIP', 6: 'TCP', 17: 'UDP', 41: 'IPv6', 47: 'GRE', 50: 'ESP', 51: 'AH', 58: 'ICMPv6', 89: 'OSPF', 103: 'PIM', 112: 'VRRP', 132: 'SCTP' };

export function ip4str(b, o) { return `${b[o]}.${b[o + 1]}.${b[o + 2]}.${b[o + 3]}`; }
export function ip6str(b, o) {
  const g = [];
  for (let i = 0; i < 8; i++) g.push(u16(b, o + i * 2));
  // longest run of zeros
  let bs = -1, bl = 0;
  for (let i = 0; i < 8;) {
    if (g[i] !== 0) { i++; continue; }
    let j = i; while (j < 8 && g[j] === 0) j++;
    if (j - i > bl && j - i > 1) { bs = i; bl = j - i; }
    i = j;
  }
  if (bs < 0) return g.map((x) => x.toString(16)).join(':');
  const head = g.slice(0, bs).map((x) => x.toString(16)).join(':');
  const tail = g.slice(bs + bl).map((x) => x.toString(16)).join(':');
  return `${head}::${tail}`;
}
export function macstr(b, o) {
  let s = '';
  for (let i = 0; i < 6; i++) s += (i ? ':' : '') + b[o + i].toString(16).padStart(2, '0');
  return s;
}

const ETHERTYPE_NAMES = { 0x0800: 'ipv4', 0x0806: 'arp', 0x86dd: 'ipv6', 0x8035: 'rarp', 0x888e: 'eapol', 0x88cc: 'lldp', 0x8863: 'pppoed', 0x8864: 'pppoes', 0x88a8: 'vlan', 0x8100: 'vlan', 0x8847: 'mpls', 0x8848: 'mpls', 0x88e5: 'macsec', 0x8892: 'profinet', 0x88f7: 'ptp', 0x9000: 'loop' };

export function newDecodeContext() {
  return { frags: new Map(), fragWarnings: 0 };
}

// d = decoded packet; fields filled as layers are found
export function decodePacket(pkt, ctx) {
  const d = { no: pkt.no, layers: [], warnings: null, tunnel: '', vlan: null };
  const b = pkt.data;
  try {
    decodeLink(pkt.linktype, b, d, ctx);
  } catch (e) {
    warn(d, `decode error: ${e.message}`);
  }
  return d;
}

function warn(d, m) { (d.warnings || (d.warnings = [])).push(m); }

function decodeLink(lt, b, d, ctx) {
  switch (lt) {
    case 1: return decodeEthernet(b, 0, d, ctx);
    case 0: {
      if (b.length < 4) return warn(d, 'loopback header truncated');
      d.layers.push('null');
      const af = (b[0] === 0 && b[1] === 0) ? u32(b, 0) : u32le(b, 0);
      return decodeByAf(af, b, 4, d, ctx);
    }
    case 108: {
      if (b.length < 4) return warn(d, 'loopback header truncated');
      d.layers.push('loop');
      return decodeByAf(u32(b, 0), b, 4, d, ctx);
    }
    case 12: case 14: case 101: case 228: case 229:
      d.layers.push('raw');
      return decodeIpAuto(b, 0, d, ctx);
    case 113: {
      if (b.length < 16) return warn(d, 'SLL header truncated');
      d.layers.push('sll');
      const hatype = u16(b, 2), alen = u16(b, 4);
      if (hatype === 1 && alen === 6) d.eth = { src: macstr(b, 6), dst: '' };
      return decodeEtherType(u16(b, 14), b, 16, d, ctx);
    }
    case 276: {
      if (b.length < 20) return warn(d, 'SLL2 header truncated');
      d.layers.push('sll2');
      const hatype = u16(b, 8), alen = b[11];
      if (hatype === 1 && alen === 6) d.eth = { src: macstr(b, 12), dst: '' };
      return decodeEtherType(u16(b, 0), b, 20, d, ctx);
    }
    case 9: {
      d.layers.push('ppp');
      let o = 0;
      if (b[0] === 0xff && b[1] === 0x03) o = 2;
      return decodePpp(b, o, d, ctx);
    }
    case 105: return decodeWifi(b, 0, b.length, d, ctx);
    case 127: {
      if (b.length < 8) return warn(d, 'radiotap header truncated');
      d.layers.push('radiotap');
      const hlen = u16le(b, 2);
      let end = b.length;
      const fl = radiotapFlags(b, hlen);
      if (fl & 0x10) end -= 4;
      return decodeWifi(b, hlen, end, d, ctx);
    }
    case 189: case 220: case 249: return decodeUsb(lt, b, d);
    case 187: case 201: {
      d.layers.push('bluetooth');
      const o = lt === 201 ? 4 : 0;
      const t = b[o];
      const names = { 1: 'HCI command', 2: 'ACL data', 3: 'SCO data', 4: 'HCI event', 5: 'ISO data' };
      d.bt = { type: names[t] || `type ${t}`, dirIn: lt === 201 ? (u32(b, 0) & 1) === 1 : null, len: b.length - o - 1 };
      if (t === 1 && b.length >= o + 3) d.bt.opcode = u16le(b, o + 1);
      if (t === 4 && b.length >= o + 2) d.bt.event = b[o + 1];
      return;
    }
    default:
      d.layers.push(`link${lt}`);
      warn(d, `link type ${lt} not decoded`);
  }
}

function radiotapFlags(b, hlen) {
  let p = 4;
  const present = [];
  for (;;) {
    if (p + 4 > hlen) break;
    const w = u32le(b, p); present.push(w); p += 4;
    if (!(w & 0x80000000)) break;
  }
  const w0 = present[0] || 0;
  if (w0 & 1) { p = (p + 7) & ~7; p += 8; }
  if (w0 & 2) return p < hlen ? b[p] : 0;
  return 0;
}

function decodeByAf(af, b, o, d, ctx) {
  if (af === 2) return decodeIPv4(b, o, d, ctx);
  if (af === 24 || af === 28 || af === 30 || af === 10) return decodeIPv6(b, o, d, ctx);
  return decodeIpAuto(b, o, d, ctx);
}

function decodeIpAuto(b, o, d, ctx) {
  if (o >= b.length) return;
  const v = b[o] >> 4;
  if (v === 4) return decodeIPv4(b, o, d, ctx);
  if (v === 6) return decodeIPv6(b, o, d, ctx);
  warn(d, `unknown IP version ${v}`);
}

function decodeEthernet(b, o, d, ctx) {
  if (b.length < o + 14) { d.layers.push('eth'); return warn(d, 'Ethernet header truncated'); }
  d.layers.push('eth');
  if (!d.eth) d.eth = { dst: macstr(b, o), src: macstr(b, o + 6) };
  const t = u16(b, o + 12);
  if (t < 0x0600) {
    // 802.3 length + LLC
    const dsap = b[o + 14], ssap = b[o + 15];
    if (dsap === 0xaa && ssap === 0xaa && b.length >= o + 22) { d.layers.push('llc'); return decodeEtherType(u16(b, o + 20), b, o + 22, d, ctx); }
    d.layers.push(dsap === 0x42 ? 'stp' : 'llc');
    return;
  }
  return decodeEtherType(t, b, o + 14, d, ctx);
}

function decodeEtherType(t, b, o, d, ctx) {
  for (let guard = 0; guard < 8; guard++) {
    if (t === 0x8100 || t === 0x88a8 || t === 0x9100) {
      if (b.length < o + 4) return warn(d, 'VLAN tag truncated');
      d.layers.push('vlan');
      (d.vlan || (d.vlan = [])).push(u16(b, o) & 0x0fff);
      t = u16(b, o + 2); o += 4;
      continue;
    }
    break;
  }
  switch (t) {
    case 0x0800: return decodeIPv4(b, o, d, ctx);
    case 0x86dd: return decodeIPv6(b, o, d, ctx);
    case 0x0806: return decodeArp(b, o, d);
    case 0x8847: case 0x8848: {
      d.layers.push('mpls');
      const labels = [];
      for (let i = 0; i < 16 && o + 4 <= b.length; i++) {
        const w = u32(b, o); o += 4;
        labels.push(w >>> 12);
        if (w & 0x100) break;
      }
      d.mpls = labels;
      if (o < b.length) {
        const v = b[o] >> 4;
        if (v === 4 || v === 6) return decodeIpAuto(b, o, d, ctx);
        if (v === 0 && o + 4 + 14 <= b.length) return decodeEthernet(b, o + 4, d, ctx); // pseudowire control word
      }
      return;
    }
    case 0x8864: {
      if (b.length < o + 8) return warn(d, 'PPPoE header truncated');
      d.layers.push('pppoes');
      d.pppoe = { session: u16(b, o + 2) };
      return decodePpp(b, o + 6, d, ctx);
    }
    case 0x8863: d.layers.push('pppoed'); d.pppoe = { code: b[o + 1] }; return;
    case 0x888e: return decodeEapol(b, o, d);
    case 0x6558: return decodeEthernet(b, o, d, ctx);
    default: d.layers.push(ETHERTYPE_NAMES[t] || `ethertype 0x${t.toString(16).padStart(4, '0')}`);
  }
}

function decodePpp(b, o, d, ctx) {
  if (o >= b.length) return;
  let proto = b[o];
  if (proto & 1) o += 1; else { proto = u16(b, o); o += 2; }
  if (proto === 0x21) return decodeIPv4(b, o, d, ctx);
  if (proto === 0x57) return decodeIPv6(b, o, d, ctx);
  const n = { 0xc021: 'lcp', 0xc023: 'pap', 0xc223: 'chap', 0x8021: 'ipcp', 0x8057: 'ipv6cp', 0xfd: 'ccp' };
  d.layers.push(n[proto] || `ppp 0x${proto.toString(16)}`);
}

function decodeArp(b, o, d) {
  d.layers.push('arp');
  if (b.length < o + 28) return warn(d, 'ARP truncated');
  const htype = u16(b, o), ptype = u16(b, o + 2), hl = b[o + 4], pl = b[o + 5], op = u16(b, o + 6);
  if (htype !== 1 || ptype !== 0x0800 || hl !== 6 || pl !== 4) { d.arp = { op, unsupported: true }; return; }
  d.arp = { op, sha: macstr(b, o + 8), spa: ip4str(b, o + 14), tha: macstr(b, o + 18), tpa: ip4str(b, o + 24) };
}

function decodeEapol(b, o, d) {
  d.layers.push('eapol');
  if (b.length < o + 4) return;
  const type = b[o + 1];
  const e = { type };
  if (type === 3 && b.length >= o + 7) {
    const ki = u16(b, o + 5);
    e.keyInfo = ki;
    const ack = ki & 0x80, mic = ki & 0x100, install = ki & 0x40, secure = ki & 0x200, pairwise = ki & 0x08;
    if (pairwise) {
      if (ack && !mic) e.msg = 1;
      else if (ack && mic && install) e.msg = 3;
      else if (!ack && mic) e.msg = secure ? 4 : 2;
    } else e.msg = 'group';
  } else if (type === 0) e.eap = true;
  d.eapol = e;
}

// --- IP --------------------------------------------------------------------
function decodeIPv4(b, o, d, ctx) {
  d.layers.push('ip');
  if (b.length < o + 20) return warn(d, 'IPv4 header truncated');
  const ihl = (b[o] & 0x0f) * 4;
  if (ihl < 20) return warn(d, `IPv4 header length ${ihl} invalid`);
  const total = u16(b, o + 2);
  const id = u16(b, o + 4), ff = u16(b, o + 6);
  const mf = (ff & 0x2000) !== 0, off = (ff & 0x1fff) * 8;
  const proto = b[o + 9];
  const ip = { ver: 4, src: ip4str(b, o + 12), dst: ip4str(b, o + 16), proto, ttl: b[o + 8], id, len: total };
  if (!d.ip) d.ip = ip; else d.innerIp = ip;
  let end = o + total;
  if (total < ihl) { warn(d, `IPv4 total length ${total} below header length`); end = b.length; }
  if (end > b.length) { d.ipTruncated = true; end = b.length; }
  let payload = b.subarray(o + ihl, end);
  if (mf || off) {
    const r = defrag(ctx, `4|${ip.src}|${ip.dst}|${id}|${proto}`, off, mf, payload, d);
    ip.fragment = { offset: off, mf };
    if (!r) { d.layers.push('fragment'); return; }
    payload = r;
  }
  return decodeIpPayload(proto, payload, d, ctx, ip);
}

function decodeIPv6(b, o, d, ctx) {
  d.layers.push('ipv6');
  if (b.length < o + 40) return warn(d, 'IPv6 header truncated');
  const plen = u16(b, o + 4);
  let nh = b[o + 6];
  const ip = { ver: 6, src: ip6str(b, o + 8), dst: ip6str(b, o + 24), proto: nh, ttl: b[o + 7], len: plen + 40 };
  if (!d.ip) d.ip = ip; else d.innerIp = ip;
  let end = o + 40 + plen;
  if (plen === 0) end = b.length; // jumbogram or unknown
  if (end > b.length) { d.ipTruncated = true; end = b.length; }
  let p = o + 40;
  const ext = [];
  let frag = null;
  for (let guard = 0; guard < 16; guard++) {
    if (nh === 0 || nh === 43 || nh === 60 || nh === 135 || nh === 139 || nh === 140) {
      if (p + 2 > end) break;
      ext.push(nh);
      const next = b[p], len = (b[p + 1] + 1) * 8;
      nh = next; p += len;
      continue;
    }
    if (nh === 44) {
      if (p + 8 > end) break;
      ext.push(44);
      const next = b[p], fo = u16(b, p + 2);
      frag = { offset: fo & 0xfff8, mf: (fo & 1) === 1, id: u32(b, p + 4) };
      nh = next; p += 8;
      continue;
    }
    if (nh === 51) {
      if (p + 2 > end) break;
      ext.push(51);
      const next = b[p], len = (b[p + 1] + 2) * 4;
      nh = next; p += len;
      continue;
    }
    break;
  }
  ip.proto = nh;
  if (ext.length) ip.ext = ext;
  if (p > end) return warn(d, 'IPv6 extension headers overrun the packet');
  let payload = b.subarray(p, end);
  if (frag) {
    ip.fragment = frag;
    const r = defrag(ctx, `6|${ip.src}|${ip.dst}|${frag.id}`, frag.offset, frag.mf, payload, d);
    if (!r) { d.layers.push('fragment'); return; }
    payload = r;
  }
  return decodeIpPayload(nh, payload, d, ctx, ip);
}

function defrag(ctx, key, off, mf, payload, d) {
  let st = ctx.frags.get(key);
  if (!st) { st = { parts: [], total: -1, frames: [] }; ctx.frags.set(key, st); }
  st.frames.push(d.no);
  for (const p of st.parts) {
    if (off < p.off + p.data.length && off + payload.length > p.off) {
      const s = Math.max(off, p.off), e = Math.min(off + payload.length, p.off + p.data.length);
      let same = true;
      for (let i = s; i < e; i++) if (payload[i - off] !== p.data[i - p.off]) { same = false; break; }
      (ctx.fragOverlaps || (ctx.fragOverlaps = [])).push({ frame: d.no, key, differs: !same });
    }
  }
  st.parts.push({ off, data: payload.slice() });
  if (!mf) st.total = off + payload.length;
  if (st.total < 0) return null;
  // check coverage
  const parts = st.parts.slice().sort((a, b) => a.off - b.off);
  let cov = 0;
  for (const p of parts) { if (p.off > cov) return null; cov = Math.max(cov, p.off + p.data.length); }
  if (cov < st.total) return null;
  const out = new Uint8Array(st.total);
  // first-arrival wins: write in reverse arrival order
  for (let i = st.parts.length - 1; i >= 0; i--) {
    const p = st.parts[i];
    out.set(p.data.subarray(0, Math.max(0, Math.min(p.data.length, st.total - p.off))), p.off);
  }
  ctx.frags.delete(key);
  d.reassembled = st.frames.slice();
  return out;
}

function decodeIpPayload(proto, p, d, ctx, ip) {
  switch (proto) {
    case 6: return decodeTcp(p, d);
    case 17: return decodeUdp(p, d, ctx);
    case 1: return decodeIcmp(p, d, 4);
    case 58: return decodeIcmp(p, d, 6);
    case 132: return decodeSctp(p, d);
    case 4: case 41:
      if (d.tunnel) { d.layers.push(proto === 4 ? 'ipip' : 'ipv6'); return; }
      d.tunnel = proto === 4 ? 'IP-in-IP' : (ip.ver === 4 ? '6in4' : 'IPv6-in-IPv6');
      d.outerIp = ip; d.ip = null;
      if (proto === 4) return decodeIPv4(p, 0, d, ctx);
      decodeIPv6(p, 0, d, ctx);
      if (proto === 41 && ip.ver === 4 && d.ip && (/^2002:/.test(d.ip.src) || /^2002:/.test(d.ip.dst))) d.tunnel = '6to4';
      return;
    case 47: return decodeGre(p, d, ctx, ip);
    case 2: d.layers.push('igmp'); return;
    case 50: d.layers.push('esp'); if (p.length >= 4) d.esp = { spi: u32(p, 0) }; return;
    case 89: d.layers.push('ospf'); return;
    case 112: d.layers.push('vrrp'); return;
    case 103: d.layers.push('pim'); return;
    default: d.layers.push(IP_PROTOS[proto] ? IP_PROTOS[proto].toLowerCase() : `ipproto ${proto}`);
  }
}

function decodeGre(p, d, ctx, ip) {
  d.layers.push('gre');
  if (p.length < 4) return warn(d, 'GRE header truncated');
  const flags = u16(p, 0), proto = u16(p, 2);
  let o = 4;
  if (flags & 0x8000) o += 4;
  if (flags & 0x2000) o += 4;
  if (flags & 0x1000) o += 4;
  if ((flags & 7) === 1 && (flags & 0x80)) o += 4; // enhanced GRE ack
  if (d.tunnel) return;
  d.tunnel = 'GRE'; d.outerIp = ip; d.ip = null;
  if (proto === 0x0800) return decodeIPv4(p, o, d, ctx);
  if (proto === 0x86dd) return decodeIPv6(p, o, d, ctx);
  if (proto === 0x6558) return decodeEthernet(p, o, d, ctx);
  if (proto === 0x880b) { d.tunnel = 'PPTP GRE'; return decodePpp(p, o, d, ctx); }
  if (proto === 0x88be || proto === 0x22eb) { d.tunnel = 'ERSPAN'; return decodeEthernet(p, o + (proto === 0x88be ? 8 : 12), d, ctx); }
}

const TCP_FLAG_NAMES = ['FIN', 'SYN', 'RST', 'PSH', 'ACK', 'URG', 'ECE', 'CWR'];
export function tcpFlagStr(f) { return TCP_FLAG_NAMES.filter((_, i) => f & (1 << i)).join(',') || 'none'; }

function decodeTcp(p, d) {
  d.layers.push('tcp');
  if (p.length < 20) return warn(d, 'TCP header truncated');
  const hl = (p[12] >> 4) * 4;
  const t = { sport: u16(p, 0), dport: u16(p, 2), seq: u32(p, 4), ack: u32(p, 8), flags: p[13], win: u16(p, 14), hlen: hl };
  if (hl < 20) { warn(d, `TCP header length ${hl} invalid`); t.payload = p.subarray(p.length); }
  else t.payload = p.subarray(Math.min(hl, p.length));
  d.tcp = t;
  d.l4 = 'tcp'; d.sport = t.sport; d.dport = t.dport;
}

function decodeUdp(p, d, ctx) {
  d.layers.push('udp');
  if (p.length < 8) return warn(d, 'UDP header truncated');
  const len = u16(p, 4);
  const u = { sport: u16(p, 0), dport: u16(p, 2), len };
  let end = len >= 8 && len <= p.length ? len : p.length;
  u.payload = p.subarray(8, end);
  d.udp = u; d.l4 = 'udp'; d.sport = u.sport; d.dport = u.dport;
  if (d.tunnel) return;
  const pl = u.payload;
  const port = (x) => u.sport === x || u.dport === x;
  if (u.dport === 4789 && pl.length >= 8 + 14 && (pl[0] & 0x08)) {
    d.tunnel = 'VXLAN'; d.outerIp = d.ip; d.outerUdp = u; d.vni = (pl[4] << 16) | (pl[5] << 8) | pl[6];
    d.ip = null; d.udp = null; d.l4 = null; d.sport = d.dport = undefined; d.eth = null;
    return decodeEthernet(pl, 8, d, ctx);
  }
  if (u.dport === 6081 && pl.length >= 8) {
    const optLen = (pl[0] & 0x3f) * 4, pt = u16(pl, 2);
    d.tunnel = 'Geneve'; d.outerIp = d.ip; d.outerUdp = u; d.vni = (pl[4] << 16) | (pl[5] << 8) | pl[6];
    d.ip = null; d.udp = null; d.l4 = null; d.sport = d.dport = undefined;
    if (pt === 0x6558) { d.eth = null; return decodeEthernet(pl, 8 + optLen, d, ctx); }
    return decodeEtherType(pt, pl, 8 + optLen, d, ctx);
  }
  if (port(3544) && pl.length >= 40) {
    let o = 0;
    for (let i = 0; i < 2; i++) {
      if (u16(pl, o) === 0x0000 && pl.length >= o + 8 + 40) o += 8;
      else if (u16(pl, o) === 0x0001 && pl.length >= o + 4) o += 4 + pl[o + 2] + pl[o + 3] + 9;
    }
    if (o < pl.length && (pl[o] >> 4) === 6) {
      d.tunnel = 'Teredo'; d.outerIp = d.ip; d.outerUdp = u;
      d.ip = null; d.udp = null; d.l4 = null; d.sport = d.dport = undefined;
      return decodeIPv6(pl, o, d, ctx);
    }
  }
}

function decodeIcmp(p, d, ver) {
  d.layers.push(ver === 4 ? 'icmp' : 'icmpv6');
  if (p.length < 4) return warn(d, 'ICMP header truncated');
  const ic = { ver, type: p[0], code: p[1] };
  if ((ver === 4 && (ic.type === 0 || ic.type === 8)) || (ver === 6 && (ic.type === 128 || ic.type === 129))) {
    if (p.length >= 8) { ic.id = u16(p, 4); ic.seq = u16(p, 6); ic.payload = p.subarray(8); }
    ic.echo = (ver === 4 ? ic.type === 8 : ic.type === 128) ? 'request' : 'reply';
  } else if (ver === 6 && (ic.type === 135 || ic.type === 136) && p.length >= 24) {
    ic.target = ip6str(p, 8);
  }
  d.icmp = ic; d.l4 = ver === 4 ? 'icmp' : 'icmpv6';
}

const SCTP_CHUNKS = { 0: 'DATA', 1: 'INIT', 2: 'INIT_ACK', 3: 'SACK', 4: 'HEARTBEAT', 5: 'HEARTBEAT_ACK', 6: 'ABORT', 7: 'SHUTDOWN', 8: 'SHUTDOWN_ACK', 9: 'ERROR', 10: 'COOKIE_ECHO', 11: 'COOKIE_ACK', 14: 'SHUTDOWN_COMPLETE' };
function decodeSctp(p, d) {
  d.layers.push('sctp');
  if (p.length < 12) return warn(d, 'SCTP header truncated');
  const s = { sport: u16(p, 0), dport: u16(p, 2), vtag: u32(p, 4), chunks: [] };
  let o = 12;
  for (let g = 0; g < 64 && o + 4 <= p.length; g++) {
    const t = p[o], l = u16(p, o + 2);
    const c = { type: SCTP_CHUNKS[t] || `type ${t}` };
    if (t === 0 && l >= 16 && o + 16 <= p.length) c.ppid = u32(p, o + 12);
    s.chunks.push(c);
    if (l < 4) break;
    o += (l + 3) & ~3;
  }
  d.sctp = s; d.l4 = 'sctp'; d.sport = s.sport; d.dport = s.dport;
}

// --- 802.11 ----------------------------------------------------------------
const MGMT_SUB = { 0: 'Association Request', 1: 'Association Response', 2: 'Reassociation Request', 3: 'Reassociation Response', 4: 'Probe Request', 5: 'Probe Response', 8: 'Beacon', 9: 'ATIM', 10: 'Disassociation', 11: 'Authentication', 12: 'Deauthentication', 13: 'Action' };

function decodeWifi(b, o, end, d, ctx) {
  d.layers.push('wlan');
  if (end - o < 10) return warn(d, '802.11 header truncated');
  const fc = u16le(b, o);
  const type = (fc >> 2) & 3, sub = (fc >> 4) & 0xf;
  const flags = fc >> 8;
  const toDs = flags & 1, fromDs = (flags & 2) >> 1, prot = (flags & 0x40) !== 0;
  const w = { type, subtype: sub, protected: prot };
  const a1 = end - o >= 10 ? macstr(b, o + 4) : '', a2 = end - o >= 16 ? macstr(b, o + 10) : '', a3 = end - o >= 22 ? macstr(b, o + 16) : '';
  w.ra = a1; w.ta = a2;
  if (type === 0) {
    w.kind = MGMT_SUB[sub] || `mgmt ${sub}`;
    w.bssid = a3; w.sa = a2; w.da = a1;
    let ie = o + 24;
    if (sub === 8 || sub === 5) ie += 12;
    else if (sub === 0) ie += 4;
    else if (sub === 2) ie += 10;
    else if (sub === 1 || sub === 3) ie += 6;
    else if (sub === 11) { if (end - o >= 30) w.authAlg = u16le(b, o + 24); ie = end; }
    else if (sub === 12 || sub === 10) { if (end - o >= 26) w.reason = u16le(b, o + 24); ie = end; }
    else if (sub !== 4) ie = end;
    for (let g = 0; g < 256 && ie + 2 <= end; g++) {
      const id = b[ie], l = b[ie + 1];
      if (ie + 2 + l > end) break;
      if (id === 0) {
        let s = '';
        for (let i = 0; i < l; i++) s += String.fromCharCode(b[ie + 2 + i]);
        try { s = decodeURIComponent(escape(s)); } catch { /* keep latin1 */ }
        w.ssid = s; w.ssidHidden = l === 0 || [...s].every((c) => c === '\0');
      } else if (id === 48) w.rsn = true;
      else if (id === 3 && l >= 1) w.channel = b[ie + 2];
      else if (id === 221 && l >= 4 && b[ie + 2] === 0 && b[ie + 3] === 0x50 && b[ie + 4] === 0xf2 && b[ie + 5] === 1) w.wpa = true;
      ie += 2 + l;
    }
    d.wlan = w;
    return;
  }
  if (type === 1) { w.kind = 'Control'; d.wlan = w; return; }
  if (type === 2) {
    w.kind = 'Data';
    if (!toDs && !fromDs) { w.bssid = a3; w.sa = a2; w.da = a1; }
    else if (toDs && !fromDs) { w.bssid = a1; w.sa = a2; w.da = a3; }
    else if (!toDs && fromDs) { w.bssid = a2; w.sa = a3; w.da = a1; }
    else { w.bssid = a1; w.sa = end - o >= 30 ? macstr(b, o + 24) : ''; w.da = a3; }
    let hl = 24 + (toDs && fromDs ? 6 : 0);
    if (sub & 0x8) hl += 2;
    if ((sub & 0x8) && (flags & 0x80)) hl += 4;
    d.wlan = w;
    if (sub & 0x4) return; // null data
    if (prot) { d.layers.push('encrypted'); return; }
    const p = o + hl;
    if (end - p >= 8 && b[p] === 0xaa && b[p + 1] === 0xaa && b[p + 2] === 0x03) {
      d.layers.push('llc');
      d.eth = { src: w.sa, dst: w.da };
      return decodeEtherType(u16(b, p + 6), b.subarray(0, end), p + 8, d, ctx);
    }
    return;
  }
  d.wlan = w;
}

// --- USB -------------------------------------------------------------------
const USB_XFER = ['isochronous', 'interrupt', 'control', 'bulk'];
function decodeUsb(lt, b, d) {
  d.layers.push('usb');
  const u = {};
  if (lt === 189 || lt === 220) {
    const hl = lt === 189 ? 48 : 64;
    if (b.length < hl) return warn(d, 'USB header truncated');
    u.urbType = String.fromCharCode(b[8]);
    u.xfer = USB_XFER[b[9]] || `type ${b[9]}`;
    u.endpoint = b[10] & 0x7f; u.dirIn = (b[10] & 0x80) !== 0;
    u.device = b[11]; u.bus = u16le(b, 12);
    u.setupFlag = b[14]; u.dataFlag = b[15];
    u.status = u32le(b, 28) | 0;
    u.urbLen = u32le(b, 32); u.dataLen = u32le(b, 36);
    if (u.setupFlag === 0) u.setup = b.subarray(40, 48);
    u.data = b.subarray(hl);
    u.complete = u.urbType === 'C';
    u.fromDevice = u.urbType === 'C' && u.dirIn;
  } else {
    if (b.length < 27) return warn(d, 'USBPcap header truncated');
    const hl = u16le(b, 0);
    u.status = u32le(b, 10) | 0;
    u.func = u16le(b, 14);
    u.info = b[16];
    u.bus = u16le(b, 17); u.device = u16le(b, 19);
    u.endpoint = b[21] & 0x7f; u.dirIn = (b[21] & 0x80) !== 0;
    u.xfer = USB_XFER[b[22]] || `type ${b[22]}`;
    u.dataLen = u32le(b, 23);
    u.complete = (u.info & 1) === 1; // 1 = PDO to FDO (completion)
    u.urbType = u.complete ? 'C' : 'S';
    if (b[22] === 2 && hl >= 28) { u.stage = b[27]; if (u.stage === 0 && b.length >= hl + 8) u.setup = b.subarray(hl, hl + 8); }
    u.data = b.subarray(Math.min(hl + (u.setup ? 8 : 0), b.length));
    u.fromDevice = u.complete && u.dirIn;
  }
  d.usb = u;
}
