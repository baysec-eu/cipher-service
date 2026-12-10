// Networking parsers + TLS/SSH fingerprints.
// Browser-safe: uses ipaddr.js for IP maths and @noble/hashes for MD5/SHA-256.
// All functions take a string and RETURN A STRING (the linear recipe path writes
// straight into a textarea, so objects would render as "[object Object]").
//
// References:
//  - JA3/JA3S: salesforce/ja3 (fields SSLVersion,Ciphers,Extensions,EllipticCurves,
//    ECPointFormats ; GREASE ignored ; MD5 of the comma/hyphen string).
//  - JA4/JA4S: FoxIO-LLC/ja4 technical_details/JA4.md.
//  - HASSH/HASSHServer: salesforce/hassh (MD5 of kex;enc;mac;compression).

import ipaddr from 'ipaddr.js';
import { md5 } from '@noble/hashes/legacy.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { bytesToHex } from '@noble/hashes/utils.js';

// ---------------------------------------------------------------------------
// small helpers
// ---------------------------------------------------------------------------
const enc = new TextEncoder();

function md5hex(str) {
  return bytesToHex(md5(enc.encode(str)));
}
function sha256_12(str) {
  return bytesToHex(sha256(enc.encode(str))).slice(0, 12);
}

// Parse a hex string (ignoring 0x, whitespace, colons, dashes) into a Uint8Array.
export function hexToBytes(str) {
  const clean = String(str || '')
    .replace(/0x/gi, '')
    .replace(/[\s:.\-,]/g, '')
    .toLowerCase();
  if (clean.length === 0) throw new Error('empty hex input');
  if (!/^[0-9a-f]+$/.test(clean)) throw new Error('input is not valid hex');
  if (clean.length % 2 !== 0) throw new Error('hex input has an odd number of nibbles');
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  return out;
}

function kv(rows) {
  // rows: [ [label, value], ... ]  ->  aligned "label: value" lines
  const width = rows.reduce((m, r) => Math.max(m, r[0].length), 0);
  return rows.map(([k, v]) => `${k.padEnd(width)} : ${v}`).join('\n');
}

// A minimal sequential byte reader.
class Reader {
  constructor(bytes) { this.b = bytes; this.o = 0; }
  need(n) { if (this.o + n > this.b.length) throw new Error(`truncated: need ${n} byte(s) at offset ${this.o}, have ${this.b.length - this.o}`); }
  u8() { this.need(1); return this.b[this.o++]; }
  u16() { this.need(2); const v = (this.b[this.o] << 8) | this.b[this.o + 1]; this.o += 2; return v; }
  u24() { this.need(3); const v = (this.b[this.o] << 16) | (this.b[this.o + 1] << 8) | this.b[this.o + 2]; this.o += 3; return v; }
  u32() { this.need(4); const v = (this.b[this.o] * 0x1000000) + (this.b[this.o + 1] << 16) + (this.b[this.o + 2] << 8) + this.b[this.o + 3]; this.o += 4; return v; }
  bytes(n) { this.need(n); const s = this.b.slice(this.o, this.o + n); this.o += n; return s; }
  get remaining() { return this.b.length - this.o; }
}

// ---------------------------------------------------------------------------
// IPv4 parse
// ---------------------------------------------------------------------------
export function parseIPv4(input) {
  const ip = String(input || '').trim();
  if (!ipaddr.IPv4.isValid(ip)) return `Error: "${ip}" is not a valid IPv4 address`;
  const addr = ipaddr.IPv4.parse(ip);
  const octets = addr.octets;
  const intval = octets[0] * 0x1000000 + octets[1] * 0x10000 + octets[2] * 0x100 + octets[3];
  const first = octets[0];
  let cls = 'E (reserved)';
  if (first < 128) cls = 'A';
  else if (first < 192) cls = 'B';
  else if (first < 224) cls = 'C';
  else if (first < 240) cls = 'D (multicast)';
  const range = addr.range(); // unicast / private / loopback / multicast / linkLocal / broadcast ...
  const reverse = `${octets[3]}.${octets[2]}.${octets[1]}.${octets[0]}.in-addr.arpa`;
  const bin = octets.map(o => o.toString(2).padStart(8, '0')).join('.');
  const hex = '0x' + octets.map(o => o.toString(16).padStart(2, '0')).join('');
  return kv([
    ['Address', addr.toString()],
    ['Version', 'IPv4'],
    ['Integer', String(intval)],
    ['Hex', hex],
    ['Binary', bin],
    ['Class', cls],
    ['Range', range],
    ['Is private', String(range === 'private')],
    ['Is public', String(range === 'unicast')],
    ['Is loopback', String(range === 'loopback')],
    ['Is multicast', String(range === 'multicast')],
    ['Reverse DNS', reverse]
  ]);
}

// ---------------------------------------------------------------------------
// IPv6 parse
// ---------------------------------------------------------------------------
export function parseIPv6(input) {
  const ip = String(input || '').trim();
  if (!ipaddr.IPv6.isValid(ip)) return `Error: "${ip}" is not a valid IPv6 address`;
  const addr = ipaddr.IPv6.parse(ip);
  const parts = addr.parts; // 8 x 16-bit
  const full = parts.map(p => p.toString(16).padStart(4, '0')).join(':');
  const compressed = addr.toString();
  const range = addr.range(); // unicast / linkLocal / uniqueLocal / loopback / multicast / ipv4Mapped ...
  let typeLabel = range;
  if (range === 'unicast') typeLabel = 'global unicast';
  else if (range === 'uniqueLocal') typeLabel = 'unique local (ULA, fc00::/7)';
  else if (range === 'linkLocal') typeLabel = 'link-local (fe80::/10)';
  const rows = [
    ['Address', compressed],
    ['Version', 'IPv6'],
    ['Expanded', full],
    ['Compressed', compressed],
    ['Type', typeLabel],
    ['Range', range]
  ];
  if (addr.isIPv4MappedAddress()) {
    rows.push(['Embedded IPv4', addr.toIPv4Address().toString()]);
  }
  // Reverse DNS (ip6.arpa): reversed nibbles
  const nibbles = parts.map(p => p.toString(16).padStart(4, '0')).join('').split('').reverse().join('.');
  rows.push(['Reverse DNS', nibbles + '.ip6.arpa']);
  return kv(rows);
}

// ---------------------------------------------------------------------------
// Change IP format (both-way: formats round-trip)
// ---------------------------------------------------------------------------
function ipv4ToInt(addr) {
  const o = addr.octets;
  return o[0] * 0x1000000 + o[1] * 0x10000 + o[2] * 0x100 + o[3];
}
function intToIpv4(n) {
  n = n >>> 0;
  return ipaddr.fromByteArray([(n >>> 24) & 255, (n >>> 16) & 255, (n >>> 8) & 255, n & 255]);
}
function detectIpFormat(s) {
  const t = s.trim();
  if (t.includes(':')) return 'ipv6';
  if (t.includes('.')) return 'dotted';
  if (/^0x[0-9a-f]+$/i.test(t)) return 'hex';
  if (/^0b[01]+$/i.test(t)) return 'binary';
  if (/^0o?[0-7]+$/i.test(t) && /^0o/i.test(t)) return 'octal';
  if (/^[01]{9,32}$/.test(t)) return 'binary';
  if (/^[0-9a-f]{8}$/i.test(t) && /[a-f]/i.test(t)) return 'hex';
  if (/^\d+$/.test(t)) return 'integer';
  if (/^[0-9a-f]+$/i.test(t)) return 'hex';
  return 'dotted';
}
function parseIpToInt(s, fmt) {
  const t = s.trim();
  switch (fmt) {
    case 'dotted': {
      if (!ipaddr.IPv4.isValid(t)) throw new Error(`"${t}" is not dotted-decimal IPv4`);
      return ipv4ToInt(ipaddr.IPv4.parse(t));
    }
    case 'integer': {
      const n = Number(t);
      if (!Number.isInteger(n) || n < 0 || n > 0xffffffff) throw new Error(`"${t}" is not a 32-bit integer`);
      return n;
    }
    case 'hex': {
      const n = parseInt(t.replace(/^0x/i, ''), 16);
      if (isNaN(n) || n < 0 || n > 0xffffffff) throw new Error(`"${t}" is not a 32-bit hex value`);
      return n >>> 0;
    }
    case 'octal': {
      const n = parseInt(t.replace(/^0o?/i, ''), 8);
      if (isNaN(n) || n < 0 || n > 0xffffffff) throw new Error(`"${t}" is not a 32-bit octal value`);
      return n >>> 0;
    }
    case 'binary': {
      const n = parseInt(t.replace(/^0b/i, ''), 2);
      if (isNaN(n) || n < 0 || n > 0xffffffff) throw new Error(`"${t}" is not a 32-bit binary value`);
      return n >>> 0;
    }
    default: throw new Error(`unknown input format ${fmt}`);
  }
}
function formatIpFromInt(n, fmt) {
  switch (fmt) {
    case 'dotted': return intToIpv4(n).toString();
    case 'integer': return String(n >>> 0);
    case 'hex': return '0x' + (n >>> 0).toString(16).padStart(8, '0');
    case 'octal': return '0o' + (n >>> 0).toString(8);
    case 'binary': return (n >>> 0).toString(2).padStart(32, '0');
    default: throw new Error(`unknown output format ${fmt}`);
  }
}
export function changeIpFormat(input, outputFormat, inputFormat) {
  const s = String(input || '').trim();
  const outFmt = (outputFormat || 'integer').toLowerCase();
  let inFmt = (inputFormat || 'auto').toLowerCase();
  if (inFmt === 'auto') inFmt = detectIpFormat(s);
  // IPv6 path: support address <-> hex(0x...) <-> integer(decimal).
  if (inFmt === 'ipv6' || outFmt === 'ipv6') {
    let big;
    if (inFmt === 'ipv6') {
      if (!ipaddr.IPv6.isValid(s)) throw new Error(`"${s}" is not a valid IPv6 address`);
      const b = ipaddr.IPv6.parse(s).toByteArray();
      big = b.reduce((acc, x) => (acc << 8n) | BigInt(x), 0n);
    } else if (inFmt === 'hex') {
      big = BigInt('0x' + s.replace(/^0x/i, ''));
    } else if (inFmt === 'integer') {
      big = BigInt(s);
    } else {
      throw new Error('IPv6 conversion supports ipv6 / hex / integer formats');
    }
    if (outFmt === 'ipv6') {
      const bytes = [];
      let v = big;
      for (let i = 0; i < 16; i++) { bytes.unshift(Number(v & 0xffn)); v >>= 8n; }
      return ipaddr.fromByteArray(bytes).toString();
    }
    if (outFmt === 'hex') return '0x' + big.toString(16).padStart(32, '0');
    if (outFmt === 'integer') return big.toString();
    throw new Error('IPv6 conversion supports ipv6 / hex / integer formats');
  }
  const n = parseIpToInt(s, inFmt);
  return formatIpFromInt(n, outFmt);
}

// ---------------------------------------------------------------------------
// Parse IP Range / CIDR  (IPv4 + IPv6 ; summary or expansion)
// ---------------------------------------------------------------------------
function bytesToBig(bytes) { return bytes.reduce((a, x) => (a << 8n) | BigInt(x), 0n); }
function bigToBytes(big, len) { const out = []; let v = big; for (let i = 0; i < len; i++) { out.unshift(Number(v & 0xffn)); v >>= 8n; } return out; }

export function parseIpRangeCidr(input, output, expandLimit) {
  const s = String(input || '').trim();
  const mode = (output || 'summary').toLowerCase();
  const limit = Math.max(1, parseInt(expandLimit, 10) || 256);

  let startAddr, endAddr, kind, cidrPrefix = null;

  if (s.includes('/')) {
    // CIDR
    let parsed;
    try { parsed = ipaddr.parseCIDR(s); } catch (e) { return `Error: invalid CIDR "${s}" (${e.message})`; }
    const [addr, prefix] = parsed;
    kind = addr.kind();
    cidrPrefix = prefix;
    const bits = kind === 'ipv4' ? 32 : 128;
    const len = bits / 8;
    const net = bytesToBig(addr.toByteArray()) & (((1n << BigInt(bits)) - 1n) << BigInt(bits - prefix)) & ((1n << BigInt(bits)) - 1n);
    const hostBits = BigInt(bits - prefix);
    const broadcast = net | ((1n << hostBits) - 1n);
    startAddr = ipaddr.fromByteArray(bigToBytes(net, len));
    endAddr = ipaddr.fromByteArray(bigToBytes(broadcast, len));
  } else if (s.includes('-')) {
    const [a, b] = s.split('-').map(x => x.trim());
    let pa, pb;
    try { pa = ipaddr.parse(a); pb = ipaddr.parse(b); } catch (e) { return `Error: invalid range "${s}" (${e.message})`; }
    if (pa.kind() !== pb.kind()) return 'Error: range endpoints must be the same IP version';
    kind = pa.kind();
    startAddr = pa; endAddr = pb;
  } else {
    return 'Error: provide a CIDR (a.b.c.d/n) or a start-end range (a.b.c.d-e.f.g.h)';
  }

  const bits = kind === 'ipv4' ? 32 : 128;
  const len = bits / 8;
  const startBig = bytesToBig(startAddr.toByteArray());
  const endBig = bytesToBig(endAddr.toByteArray());
  if (endBig < startBig) return 'Error: range end is before range start';
  const count = endBig - startBig + 1n;

  const rows = [
    ['Input', s],
    ['Version', kind === 'ipv4' ? 'IPv4' : 'IPv6'],
    ['Network / first', startAddr.toString()],
    ['Broadcast / last', endAddr.toString()],
    ['Total addresses', count.toString()]
  ];
  if (cidrPrefix !== null) {
    rows.splice(2, 0, ['Prefix', '/' + cidrPrefix]);
    if (kind === 'ipv4') {
      const mask = cidrPrefix === 0 ? 0 : (0xffffffff << (32 - cidrPrefix)) >>> 0;
      rows.push(['Netmask', intToIpv4(mask).toString()]);
      const usable = count > 2n ? count - 2n : 0n;
      rows.push(['Usable hosts', usable.toString()]);
    }
  }
  if (mode !== 'expand') return kv(rows);

  // Expansion (bounded)
  const out = [];
  const max = BigInt(limit);
  let v = startBig;
  let n = 0n;
  while (v <= endBig && n < max) {
    out.push(ipaddr.fromByteArray(bigToBytes(v, len)).toString());
    v += 1n; n += 1n;
  }
  let footer = '';
  if (count > max) footer = `\n... (${(count - max).toString()} more; raise the expand limit to see them)`;
  return out.join('\n') + footer;
}

// ---------------------------------------------------------------------------
// Group IP addresses by subnet
// ---------------------------------------------------------------------------
export function groupIps(input, prefix) {
  const p = parseInt(prefix, 10);
  const items = String(input || '').split(/[\s,;]+/).map(x => x.trim()).filter(Boolean);
  if (items.length === 0) return 'Error: no IP addresses in input';
  const groups = new Map();
  const errors = [];
  for (const item of items) {
    let addr;
    try { addr = ipaddr.parse(item); } catch { errors.push(item); continue; }
    const bits = addr.kind() === 'ipv4' ? 32 : 128;
    const pr = isNaN(p) ? (addr.kind() === 'ipv4' ? 24 : 48) : p;
    if (pr < 0 || pr > bits) { errors.push(item); continue; }
    const len = bits / 8;
    const big = bytesToBig(addr.toByteArray());
    const net = big & (((1n << BigInt(pr)) - 1n) << BigInt(bits - pr));
    const key = ipaddr.fromByteArray(bigToBytes(net, len)).toString() + '/' + pr;
    if (!groups.has(key)) groups.set(key, []);
    groups.get(key).push(addr.toString());
  }
  const sortedKeys = [...groups.keys()].sort();
  const lines = [];
  for (const k of sortedKeys) {
    lines.push(`${k}  (${groups.get(k).length})`);
    for (const ip of groups.get(k)) lines.push(`  ${ip}`);
  }
  if (errors.length) lines.push(`\nSkipped (not valid IPs): ${errors.join(', ')}`);
  return lines.join('\n');
}

// ---------------------------------------------------------------------------
// Parse URI (RFC 3986)
// ---------------------------------------------------------------------------
export function parseUri(input) {
  const uri = String(input || '').trim();
  if (!uri) return 'Error: empty URI';
  const m = uri.match(/^(?:([^:/?#]+):)?(?:\/\/([^/?#]*))?([^?#]*)(?:\?([^#]*))?(?:#(.*))?$/);
  if (!m) return `Error: could not parse "${uri}"`;
  const [, scheme, authority, path, query, fragment] = m;
  const rows = [['URI', uri]];
  rows.push(['Scheme', scheme || '(none)']);
  if (authority !== undefined) {
    let userinfo = '', hostport = authority;
    const at = authority.lastIndexOf('@');
    if (at >= 0) { userinfo = authority.slice(0, at); hostport = authority.slice(at + 1); }
    let host = hostport, port = '';
    // IPv6 literal [::1]:443
    const v6 = hostport.match(/^\[([^\]]*)\](?::(\d+))?$/);
    if (v6) { host = v6[1]; port = v6[2] || ''; }
    else { const c = hostport.lastIndexOf(':'); if (c >= 0) { host = hostport.slice(0, c); port = hostport.slice(c + 1); } }
    rows.push(['Authority', authority]);
    if (userinfo) {
      rows.push(['Userinfo', userinfo]);
      const colon = userinfo.indexOf(':');
      if (colon >= 0) { rows.push(['  User', userinfo.slice(0, colon)]); rows.push(['  Password', userinfo.slice(colon + 1)]); }
    }
    rows.push(['Host', host]);
    if (port) rows.push(['Port', port]);
  }
  rows.push(['Path', path || '(none)']);
  if (query !== undefined) {
    rows.push(['Query', query]);
    const params = query.split('&').filter(Boolean);
    for (const pair of params) {
      const eq = pair.indexOf('=');
      const k = eq >= 0 ? pair.slice(0, eq) : pair;
      const v = eq >= 0 ? pair.slice(eq + 1) : '';
      let dk = k, dv = v;
      try { dk = decodeURIComponent(k.replace(/\+/g, ' ')); } catch { /* keep raw */ }
      try { dv = decodeURIComponent(v.replace(/\+/g, ' ')); } catch { /* keep raw */ }
      rows.push([`  ${dk}`, dv]);
    }
  }
  if (fragment !== undefined) rows.push(['Fragment', fragment]);
  return kv(rows);
}

// ---------------------------------------------------------------------------
// Packet header parsers (from hex, byte offsets per RFC/standard)
// ---------------------------------------------------------------------------
const ETHERTYPES = { 0x0800: 'IPv4', 0x0806: 'ARP', 0x86dd: 'IPv6', 0x8100: '802.1Q VLAN', 0x8847: 'MPLS unicast', 0x88cc: 'LLDP', 0x8035: 'RARP' };
function macStr(b) { return Array.from(b).map(x => x.toString(16).padStart(2, '0')).join(':'); }

export function parseEthernet(input) {
  const r = new Reader(hexToBytes(input));
  const dst = r.bytes(6), src = r.bytes(6), et = r.u16();
  const rows = [
    ['Destination MAC', macStr(dst)],
    ['Source MAC', macStr(src)]
  ];
  if (et >= 0x0600) {
    rows.push(['EtherType', '0x' + et.toString(16).padStart(4, '0') + (ETHERTYPES[et] ? ` (${ETHERTYPES[et]})` : '')]);
  } else {
    rows.push(['Length (802.3)', String(et)]);
  }
  const g = (dst[0] & 1) === 1;
  const broadcast = Array.from(dst).every(x => x === 0xff);
  rows.push(['Dst is broadcast', String(broadcast)]);
  rows.push(['Dst is multicast', String(g && !broadcast)]);
  if (r.remaining > 0) rows.push(['Payload', r.remaining + ' byte(s)']);
  return kv(rows);
}

const IP_PROTOS = { 1: 'ICMP', 2: 'IGMP', 6: 'TCP', 17: 'UDP', 41: 'IPv6', 47: 'GRE', 50: 'ESP', 51: 'AH', 58: 'ICMPv6', 89: 'OSPF', 132: 'SCTP' };

export function parseIPv4Packet(input) {
  const bytes = hexToBytes(input);
  const r = new Reader(bytes);
  const b0 = r.u8();
  const version = b0 >> 4;
  const ihl = b0 & 0x0f;
  if (version !== 4) return `Error: IP version is ${version}, expected 4`;
  const b1 = r.u8();
  const dscp = b1 >> 2;
  const ecn = b1 & 0x03;
  const totalLen = r.u16();
  const id = r.u16();
  const flagsFrag = r.u16();
  const flags = flagsFrag >> 13;
  const fragOffset = flagsFrag & 0x1fff;
  const ttl = r.u8();
  const proto = r.u8();
  const checksum = r.u16();
  const src = r.bytes(4), dst = r.bytes(4);
  const rows = [
    ['Version', String(version)],
    ['IHL', `${ihl} (${ihl * 4} bytes)`],
    ['DSCP', '0x' + dscp.toString(16)],
    ['ECN', String(ecn)],
    ['Total length', String(totalLen)],
    ['Identification', '0x' + id.toString(16).padStart(4, '0')],
    ['Flags', `0x${flags.toString(16)} (${[flags & 0x4 ? 'reserved' : '', flags & 0x2 ? 'DF' : '', flags & 0x1 ? 'MF' : ''].filter(Boolean).join(',') || 'none'})`],
    ['Fragment offset', String(fragOffset)],
    ['TTL', String(ttl)],
    ['Protocol', `${proto}${IP_PROTOS[proto] ? ` (${IP_PROTOS[proto]})` : ''}`],
    ['Header checksum', '0x' + checksum.toString(16).padStart(4, '0')],
    ['Source', ipaddr.fromByteArray(Array.from(src)).toString()],
    ['Destination', ipaddr.fromByteArray(Array.from(dst)).toString()]
  ];
  if (ihl > 5) rows.push(['Options', (ihl - 5) * 4 + ' byte(s)']);
  return kv(rows);
}

function tcpFlags(b) {
  const names = [];
  if (b & 0x80) names.push('CWR');
  if (b & 0x40) names.push('ECE');
  if (b & 0x20) names.push('URG');
  if (b & 0x10) names.push('ACK');
  if (b & 0x08) names.push('PSH');
  if (b & 0x04) names.push('RST');
  if (b & 0x02) names.push('SYN');
  if (b & 0x01) names.push('FIN');
  return names;
}

export function parseTcp(input) {
  const r = new Reader(hexToBytes(input));
  const srcPort = r.u16(), dstPort = r.u16();
  const seq = r.u32(), ack = r.u32();
  const offRes = r.u8();
  const dataOffset = offRes >> 4;
  const flagByte = r.u8();
  const window = r.u16(), checksum = r.u16(), urgent = r.u16();
  const flags = tcpFlags(flagByte);
  if (offRes & 0x01) flags.unshift('NS');
  const rows = [
    ['Source port', String(srcPort)],
    ['Destination port', String(dstPort)],
    ['Sequence number', String(seq >>> 0)],
    ['Acknowledgment', String(ack >>> 0)],
    ['Data offset', `${dataOffset} (${dataOffset * 4} bytes)`],
    ['Flags', `0x${flagByte.toString(16).padStart(2, '0')} (${flags.join(',') || 'none'})`],
    ['Window size', String(window)],
    ['Checksum', '0x' + checksum.toString(16).padStart(4, '0')],
    ['Urgent pointer', String(urgent)]
  ];
  if (dataOffset > 5) rows.push(['Options', (dataOffset - 5) * 4 + ' byte(s)']);
  return kv(rows);
}

export function parseUdp(input) {
  const r = new Reader(hexToBytes(input));
  const srcPort = r.u16(), dstPort = r.u16(), length = r.u16(), checksum = r.u16();
  return kv([
    ['Source port', String(srcPort)],
    ['Destination port', String(dstPort)],
    ['Length', `${length} (${length - 8} bytes payload)`],
    ['Checksum', '0x' + checksum.toString(16).padStart(4, '0')]
  ]);
}

// ---------------------------------------------------------------------------
// TLS parsing shared helpers (JA3 / JA4)
// ---------------------------------------------------------------------------
// GREASE values (RFC 8701): both bytes equal and of the form 0x?a.
function isGrease(v) {
  const hi = (v >> 8) & 0xff, lo = v & 0xff;
  return hi === lo && (hi & 0x0f) === 0x0a;
}

// Accepts either a TLS record (0x16 ...) or a bare handshake message.
// Returns a Reader positioned at the handshake body, plus the handshake type.
function readHandshake(bytes) {
  let off = 0;
  if (bytes[0] === 0x16) off = 5; // TLS record header: type(1)+version(2)+length(2)
  const r = new Reader(bytes.slice(off));
  const hsType = r.u8();
  r.u24(); // handshake length
  return { r, hsType };
}

// Parse the shared ClientHello/ServerHello prefix and extensions.
// kind: 'client' (cipher list) or 'server' (single cipher).
function parseHello(r, kind) {
  const version = r.u16();          // legacy_version
  r.bytes(32);                      // random
  const sidLen = r.u8(); r.bytes(sidLen);
  let ciphers = [];
  if (kind === 'client') {
    const clen = r.u16();
    for (let i = 0; i < clen / 2; i++) ciphers.push(r.u16());
    const compLen = r.u8(); r.bytes(compLen);
  } else {
    ciphers = [r.u16()];
    r.u8(); // single compression method
  }
  const extensions = []; // [ [type, dataBytes], ... ]
  if (r.remaining >= 2) {
    const extTotal = r.u16();
    const end = r.o + extTotal;
    while (r.o < end && r.remaining >= 4) {
      const type = r.u16();
      const len = r.u16();
      const data = r.bytes(len);
      extensions.push([type, data]);
    }
  }
  return { version, ciphers, extensions };
}

// ---------------------------------------------------------------------------
// JA3 / JA3S  (salesforce/ja3)
// ---------------------------------------------------------------------------
function ja3Core(bytes, kind) {
  const { r } = readHandshake(bytes);
  const { version, ciphers, extensions } = parseHello(r, kind);
  const cipherStr = ciphers.filter(c => !isGrease(c)).join('-');
  const extTypes = extensions.filter(([t]) => !isGrease(t)).map(([t]) => t);
  const extStr = extTypes.join('-');
  if (kind === 'client') {
    // Elliptic curves (supported_groups, ext 10) and EC point formats (ext 11).
    let curves = '', formats = '';
    for (const [t, data] of extensions) {
      if (t === 0x000a) {
        const er = new Reader(data);
        const listLen = er.u16();
        const vals = [];
        for (let i = 0; i < listLen / 2; i++) { const g = er.u16(); if (!isGrease(g)) vals.push(g); }
        curves = vals.join('-');
      } else if (t === 0x000b) {
        const er = new Reader(data);
        const listLen = er.u8();
        const vals = [];
        for (let i = 0; i < listLen; i++) vals.push(er.u8());
        formats = vals.join('-');
      }
    }
    const str = `${version},${cipherStr},${extStr},${curves},${formats}`;
    return { str, hash: md5hex(str) };
  }
  const str = `${version},${cipherStr},${extStr}`;
  return { str, hash: md5hex(str) };
}

export function ja3(input) {
  const { str, hash } = ja3Core(hexToBytes(input), 'client');
  return kv([['JA3', str], ['JA3 MD5', hash]]);
}
export function ja3s(input) {
  const { str, hash } = ja3Core(hexToBytes(input), 'server');
  return kv([['JA3S', str], ['JA3S MD5', hash]]);
}

// ---------------------------------------------------------------------------
// JA4 / JA4S  (FoxIO-LLC/ja4)
// ---------------------------------------------------------------------------
const JA4_VERSIONS = { 0x0304: '13', 0x0303: '12', 0x0302: '11', 0x0301: '10', 0x0300: 's3', 0x0002: 's2', 0xfeff: 'd1', 0xfefd: 'd2', 0xfefc: 'd3' };
function hex4(v) { return v.toString(16).padStart(4, '0'); }
function twoDigit(n) { return String(Math.min(n, 99)).padStart(2, '0'); }

function ja4Version(legacyVersion, extensions) {
  const sv = extensions.find(([t]) => t === 0x002b);
  if (sv) {
    // ServerHello supported_versions is a single 2-byte selected version;
    // ClientHello carries a 1-byte-length-prefixed list of versions.
    if (sv[1].length === 2) {
      const v = (sv[1][0] << 8) | sv[1][1];
      if (!isGrease(v)) return JA4_VERSIONS[v] || '00';
    } else if (sv[1].length > 2) {
      const er = new Reader(sv[1]);
      const listLen = er.u8();
      let highest = 0;
      for (let i = 0; i < listLen / 2 && er.remaining >= 2; i++) { const v = er.u16(); if (!isGrease(v) && v > highest) highest = v; }
      if (highest) return JA4_VERSIONS[highest] || '00';
    }
  }
  return JA4_VERSIONS[legacyVersion] || '00';
}

function ja4Alpn(extensions) {
  const alpnExt = extensions.find(([t]) => t === 0x0010);
  if (!alpnExt) return '00';
  try {
    const er = new Reader(alpnExt[1]);
    er.u16(); // ALPN protocol list length
    const first = er.u8(); // first protocol length
    if (first === 0) return '00';
    const val = er.bytes(first);
    const firstCh = val[0];
    const lastCh = val[val.length - 1];
    const isAlnum = (c) => (c >= 0x30 && c <= 0x39) || (c >= 0x41 && c <= 0x5a) || (c >= 0x61 && c <= 0x7a);
    if (isAlnum(firstCh) && isAlnum(lastCh)) return String.fromCharCode(firstCh) + String.fromCharCode(lastCh);
    const h = bytesToHex(val);
    return h[0] + h[h.length - 1];
  } catch { return '00'; }
}

function sortedHashOf(values) {
  const list = values.filter(v => !isGrease(v)).map(hex4).sort();
  if (list.length === 0) return '000000000000';
  return sha256_12(list.join(','));
}

export function ja4(input) {
  const { r } = readHandshake(hexToBytes(input));
  const { version, ciphers, extensions } = parseHello(r, 'client');
  const ver = ja4Version(version, extensions);
  const sni = extensions.some(([t]) => t === 0x0000) ? 'd' : 'i';
  const nonGreaseCiphers = ciphers.filter(c => !isGrease(c));
  const nonGreaseExts = extensions.filter(([t]) => !isGrease(t));
  const alpn = ja4Alpn(extensions);
  const a = `t${ver}${sni}${twoDigit(nonGreaseCiphers.length)}${twoDigit(nonGreaseExts.length)}${alpn}`;
  const b = sortedHashOf(ciphers);
  // JA4_c: extensions minus SNI (0000) and ALPN (0010), sorted, then sig algs appended (original order).
  const extForHash = nonGreaseExts.filter(([t]) => t !== 0x0000 && t !== 0x0010).map(([t]) => t);
  const extList = extForHash.map(hex4).sort();
  let sigAlgs = [];
  const sigExt = extensions.find(([t]) => t === 0x000d);
  if (sigExt) {
    const er = new Reader(sigExt[1]);
    const listLen = er.u16();
    for (let i = 0; i < listLen / 2; i++) sigAlgs.push(hex4(er.u16()));
  }
  let c;
  if (extList.length === 0 && sigAlgs.length === 0) {
    c = '000000000000';
  } else {
    const base = extList.join(',');
    const full = sigAlgs.length ? `${base}_${sigAlgs.join(',')}` : base;
    c = sha256_12(full);
  }
  const fp = `${a}_${b}_${c}`;
  return kv([['JA4', fp], ['JA4_a', a], ['JA4_b', b], ['JA4_c', c]]);
}

export function ja4s(input) {
  const { r } = readHandshake(hexToBytes(input));
  const { version, ciphers, extensions } = parseHello(r, 'server');
  const ver = ja4Version(version, extensions);
  const nonGreaseExts = extensions.filter(([t]) => !isGrease(t));
  const alpn = ja4Alpn(extensions);
  const a = `t${ver}${twoDigit(nonGreaseExts.length)}${alpn}`;
  const b = hex4(ciphers[0]); // single chosen cipher
  // JA4S_c: ServerHello extensions in the order they appear (GREASE removed), truncated sha256.
  const extList = nonGreaseExts.map(([t]) => hex4(t));
  const c = extList.length === 0 ? '000000000000' : sha256_12(extList.join(','));
  const fp = `${a}_${b}_${c}`;
  return kv([['JA4S', fp], ['JA4S_a', a], ['JA4S_b', b], ['JA4S_c', c]]);
}

// ---------------------------------------------------------------------------
// HASSH / HASSHServer  (salesforce/hassh) - SSH_MSG_KEXINIT
// ---------------------------------------------------------------------------
function readSshNameList(r) {
  const len = r.u32();
  const bytes = r.bytes(len);
  return new TextDecoder().decode(bytes);
}

// Returns the four client lists and four server lists from a KEXINIT payload.
function parseKexinit(bytes) {
  let b = bytes;
  // Strip SSH binary packet framing if present: uint32 packet_length + byte padding_length.
  if (b[0] !== 0x14 && b.length > 5 && b[5] === 0x14) b = b.slice(5);
  const r = new Reader(b);
  const msg = r.u8();
  if (msg !== 0x14) throw new Error(`not an SSH_MSG_KEXINIT (first byte 0x${msg.toString(16)}, expected 0x14)`);
  r.bytes(16); // cookie
  const kex = readSshNameList(r);
  readSshNameList(r); // server_host_key_algorithms (not used by hassh)
  const encC2S = readSshNameList(r);
  const encS2C = readSshNameList(r);
  const macC2S = readSshNameList(r);
  const macS2C = readSshNameList(r);
  const compC2S = readSshNameList(r);
  const compS2C = readSshNameList(r);
  return { kex, encC2S, encS2C, macC2S, macS2C, compC2S, compS2C };
}

export function hassh(input) {
  const p = parseKexinit(hexToBytes(input));
  const str = `${p.kex};${p.encC2S};${p.macC2S};${p.compC2S}`;
  return kv([['hasshAlgorithms', str], ['hassh', md5hex(str)]]);
}
export function hasshServer(input) {
  const p = parseKexinit(hexToBytes(input));
  const str = `${p.kex};${p.encS2C};${p.macS2C};${p.compS2C}`;
  return kv([['hasshServerAlgorithms', str], ['hasshServer', md5hex(str)]]);
}

export const netparse = {
  parseIPv4, parseIPv6, changeIpFormat, parseIpRangeCidr, groupIps, parseUri,
  parseEthernet, parseIPv4Packet, parseTcp, parseUdp,
  ja3, ja3s, ja4, ja4s, hassh, hasshServer
};
