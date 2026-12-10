// Capture file readers: classic pcap (all magic variants), pcapng, snoop.
// Streaming: packets are handed to a callback as subarray views over the input
// buffer, nothing is retained here. Malformed records produce warnings and the
// reader resynchronises where it can.
import { Gunzip } from 'fflate';
import { Decompress as ZstdDecompress } from 'fzstd';

export const LINKTYPES = {
  0: 'NULL/Loopback', 1: 'Ethernet', 9: 'PPP', 12: 'Raw IP', 14: 'Raw IP', 101: 'Raw IP', 105: 'IEEE 802.11',
  108: 'OpenBSD Loopback', 113: 'Linux cooked (SLL)', 127: 'IEEE 802.11 + radiotap', 187: 'Bluetooth HCI H4',
  189: 'USB Linux', 201: 'Bluetooth HCI H4 with pseudo-header', 220: 'USB Linux (mmapped)', 228: 'Raw IPv4',
  229: 'Raw IPv6', 249: 'USBPcap', 276: 'Linux cooked v2 (SLL2)',
};

export const DSB_TYPES = {
  0x544c534b: 'TLS key log', 0x57474b4c: 'WireGuard key log', 0x5a4e574b: 'ZigBee NWK key', 0x5a415053: 'ZigBee APS key',
  0x5353484b: 'SSH key log', 0x4f50434b: 'OPC UA key log',
};

const u16le = (b, o) => b[o] | (b[o + 1] << 8);
const u16be = (b, o) => (b[o] << 8) | b[o + 1];
const u32le = (b, o) => (b[o] | (b[o + 1] << 8) | (b[o + 2] << 16) | (b[o + 3] << 24)) >>> 0;
const u32be = (b, o) => ((b[o] << 24) | (b[o + 1] << 16) | (b[o + 2] << 8) | b[o + 3]) >>> 0;

function latin1(b, s, e) {
  let out = '';
  for (let i = s; i < e; i++) out += String.fromCharCode(b[i]);
  return out;
}
function utf8(b, s, e) {
  try { return new TextDecoder('utf-8').decode(b.subarray(s, e)); } catch { return latin1(b, s, e); }
}

export function detectFormat(b) {
  if (!b || b.length < 4) return null;
  const m = u32be(b, 0);
  if (m === 0xa1b2c3d4) return { format: 'pcap', le: false, ns: false, modified: false };
  if (m === 0xd4c3b2a1) return { format: 'pcap', le: true, ns: false, modified: false };
  if (m === 0xa1b23c4d) return { format: 'pcap', le: false, ns: true, modified: false };
  if (m === 0x4d3cb2a1) return { format: 'pcap', le: true, ns: true, modified: false };
  if (m === 0xa1b2cd34) return { format: 'pcap', le: false, ns: false, modified: true };
  if (m === 0x34cdb2a1) return { format: 'pcap', le: true, ns: false, modified: true };
  if (m === 0x0a0d0d0a) return { format: 'pcapng' };
  if (b.length >= 16 && latin1(b, 0, 8) === 'snoop\0\0\0') return { format: 'snoop' };
  return null;
}

// --- compressed capture wrappers ------------------------------------------------

export function wrapperOf(b) {
  if (!b || b.length < 6) return null;
  if (b[0] === 0x1f && b[1] === 0x8b) return 'gzip';
  if (b[0] === 0x28 && b[1] === 0xb5 && b[2] === 0x2f && b[3] === 0xfd) return 'zstd';
  if (b[0] === 0xfd && b[1] === 0x37 && b[2] === 0x7a && b[3] === 0x58 && b[4] === 0x5a && b[5] === 0) return 'xz';
  if (b[0] === 0x42 && b[1] === 0x5a && b[2] === 0x68) return 'bzip2';
  if (b[0] === 0x04 && b[1] === 0x22 && b[2] === 0x4d && b[3] === 0x18) return 'lz4';
  if (b[0] === 0x50 && b[1] === 0x4b && b[2] === 3 && b[3] === 4) return 'zip';
  if (b[0] === 0x37 && b[1] === 0x7a && b[2] === 0xbc && b[3] === 0xaf) return '7z';
  return null;
}

// Decompress gzip / zstd wrapped captures up to `limit` bytes. Returns { bytes } or { error }.
export function unwrapCapture(b, limit) {
  const w = wrapperOf(b);
  if (!w) return { bytes: b };
  if (w !== 'gzip' && w !== 'zstd') return { error: `the input is a ${w} archive, not a capture; extract the .pcap/.pcapng file from it first and load that` };
  const parts = [];
  let total = 0, over = false;
  const sink = (chunk) => { total += chunk.length; if (total > limit) { over = true; throw new Error('limit'); } parts.push(chunk); };
  try {
    if (w === 'gzip') new Gunzip(sink).push(b, true);
    else { const z = new ZstdDecompress(sink); z.push(b, true); }
  } catch (e) {
    if (over) return { error: `the input is ${w}-compressed and expands beyond the decoded size limit of ${limit} bytes; raise the decoded-size limit parameter or decompress the file first` };
    return { error: `the input looks ${w}-compressed but could not be decompressed (${e.message})` };
  }
  const out = new Uint8Array(total);
  let o = 0; for (const p of parts) { out.set(p, o); o += p.length; }
  return { bytes: out, wrapper: w };
}

// Iterate every packet. cb(pkt) where pkt = { no, tsSec, tsNs, ts, linktype, data, caplen, origlen, iface, comment }
// Returns capture metadata.
export function readCapture(b, cb) {
  const fmt = detectFormat(b);
  const meta = { format: null, variant: '', interfaces: [], sections: 0, warnings: [], comments: [], secrets: [], nameRecords: 0, stats: [], packets: 0, hardware: '', os: '', application: '' };
  if (!fmt) {
    meta.warnings.push('Unrecognised capture format (expected pcap, pcapng or snoop magic bytes).');
    return meta;
  }
  meta.format = fmt.format;
  if (fmt.format === 'pcap') readPcap(b, fmt, meta, cb);
  else if (fmt.format === 'pcapng') readPcapng(b, meta, cb);
  else readSnoop(b, meta, cb);
  return meta;
}

function readPcap(b, fmt, meta, cb) {
  const r32 = fmt.le ? u32le : u32be;
  const r16 = fmt.le ? u16le : u16be;
  meta.variant = `${fmt.le ? 'little' : 'big'}-endian, ${fmt.ns ? 'nanosecond' : 'microsecond'} timestamps${fmt.modified ? ', modified (extended record header)' : ''}`;
  if (b.length < 24) { meta.warnings.push(`pcap global header truncated (${b.length} of 24 bytes).`); return; }
  const version = `${r16(b, 4)}.${r16(b, 6)}`;
  const snaplen = r32(b, 16);
  const net = r32(b, 20);
  const linktype = net & 0x03ffffff;
  const fcsLen = (net & 0x04000000) ? ((net >>> 28) & 0x0f) * 2 : 0;
  meta.version = version;
  meta.interfaces.push({ id: 0, linktype, linkName: LINKTYPES[linktype] || `link type ${linktype}`, snaplen, tsResolution: fmt.ns ? 'ns' : 'us', fcsLen, name: '' });
  const recHdr = fmt.modified ? 24 : 16;
  let o = 24;
  let no = 0;
  const div = fmt.ns ? 1 : 1000;
  while (o < b.length) {
    if (o + recHdr > b.length) { meta.warnings.push(`Truncated record header at offset ${o} (${b.length - o} trailing byte(s) ignored).`); break; }
    const sec = r32(b, o), frac = r32(b, o + 4), incl = r32(b, o + 8), orig = r32(b, o + 12);
    const maxLen = Math.max(snaplen || 0, 262144);
    if (incl > maxLen || (fmt.ns ? frac >= 1e9 : frac >= 1e6)) {
      meta.warnings.push(`Corrupt record header at offset ${o} (captured length ${incl}, fraction ${frac}); searching for the next valid record.`);
      const n = resyncPcap(b, o + 1, r32, recHdr, maxLen, fmt.ns);
      if (n < 0) { meta.warnings.push(`No further valid records after offset ${o}.`); break; }
      meta.warnings.push(`Resynchronised at offset ${n} (${n - o} byte(s) skipped).`);
      o = n;
      continue;
    }
    const ds = o + recHdr;
    let de = ds + incl;
    let truncated = false;
    if (de > b.length) { truncated = true; meta.warnings.push(`Last packet (#${no + 1}) truncated: ${incl} byte(s) declared, ${b.length - ds} present.`); de = b.length; }
    no++;
    const caplen = de - ds;
    const end = fcsLen && caplen >= fcsLen ? de - fcsLen : de;
    cb({ no, tsSec: sec, tsNs: frac * div, ts: sec + frac * div / 1e9, linktype, data: b.subarray(ds, end), caplen, origlen: orig, iface: 0, comment: '', snapCut: orig > incl, fileTruncated: truncated });
    o = de;
  }
  meta.packets = no;
}

function resyncPcap(b, from, r32, recHdr, maxLen, ns) {
  const limit = Math.min(b.length - recHdr, from + 4 * 1024 * 1024);
  for (let p = from; p < limit; p++) {
    const incl = r32(b, p + 8), orig = r32(b, p + 12), frac = r32(b, p + 4);
    if (incl === 0 || incl > maxLen || orig < incl || frac >= (ns ? 1e9 : 1e6)) continue;
    const next = p + recHdr + incl;
    if (next === b.length) return p;
    if (next + recHdr <= b.length) {
      const i2 = r32(b, next + 8), o2 = r32(b, next + 12), f2 = r32(b, next + 4);
      if (i2 <= maxLen && o2 >= i2 && f2 < (ns ? 1e9 : 1e6) && Math.abs(r32(b, next) - r32(b, p)) < 86400 * 30) return p;
    }
  }
  return -1;
}

const KNOWN_BLOCKS = new Set([0x0a0d0d0a, 1, 2, 3, 4, 5, 6, 0x0a, 0x0bad, 0x40000bad, 9]);

function readPcapng(b, meta, cb) {
  let o = 0;
  let le = true;
  let section = null;
  let no = 0;
  let lastSec = 0, lastNs = 0;
  const r32 = (p) => (le ? u32le(b, p) : u32be(b, p));
  const r16 = (p) => (le ? u16le(b, p) : u16be(b, p));
  const options = (s, e, onOpt) => {
    let p = s;
    while (p + 4 <= e) {
      const code = r16(p), len = r16(p + 2);
      if (code === 0) break;
      if (p + 4 + len > e) { meta.warnings.push(`Option ${code} at offset ${p} overruns its block.`); break; }
      onOpt(code, p + 4, len);
      p += 4 + ((len + 3) & ~3);
    }
  };
  while (o < b.length) {
    if (o + 12 > b.length) { meta.warnings.push(`Truncated block header at offset ${o} (${b.length - o} trailing byte(s)).`); break; }
    let type = r32(o);
    if (u32be(b, o) === 0x0a0d0d0a) type = 0x0a0d0d0a;
    if (type === 0x0a0d0d0a) {
      const bom = u32le(b, o + 8);
      if (bom === 0x1a2b3c4d) le = true; else if (bom === 0x4d3c2b1a) le = false;
      else { meta.warnings.push(`Section header at offset ${o} has an invalid byte-order magic.`); }
    }
    let len = r32(o + 4);
    const bad = len < 12 || len % 4 !== 0 || (o + len > b.length && !(KNOWN_BLOCKS.has(type)));
    if (bad) {
      meta.warnings.push(`Corrupt block at offset ${o} (type 0x${type.toString(16)}, length ${len}); searching for the next block.`);
      const n = resyncPcapng(b, o + 4, r32, b.length);
      if (n < 0) { meta.warnings.push('No further valid blocks.'); break; }
      meta.warnings.push(`Resynchronised at offset ${n}.`);
      o = n;
      continue;
    }
    let blockEnd = o + len;
    let truncatedBlock = false;
    if (blockEnd > b.length) { truncatedBlock = true; meta.warnings.push(`Last block (type 0x${type.toString(16)}) truncated: ${len} byte(s) declared, ${b.length - o} present.`); blockEnd = b.length; }
    else if (r32(blockEnd - 4) !== len) meta.warnings.push(`Block at offset ${o}: trailing length ${r32(blockEnd - 4)} does not match leading length ${len}.`);
    const bodyEnd = truncatedBlock ? b.length : blockEnd - 4;
    const s = o + 8;
    try {
      if (type === 0x0a0d0d0a) {
        meta.sections++;
        section = { index: meta.sections - 1, interfaces: [] };
        meta.version = `${r16(s + 4)}.${r16(s + 6)}`;
        const v = `${le ? 'little' : 'big'}-endian`;
        if (!meta.variant) meta.variant = v; else if (!meta.variant.includes(v)) meta.variant += ` and ${v} sections`;
        options(s + 16, bodyEnd, (code, p, l) => {
          const v = utf8(b, p, p + l);
          if (code === 1) meta.comments.push({ where: `section ${section.index}`, text: v });
          else if (code === 2) meta.hardware = v;
          else if (code === 3) meta.os = v;
          else if (code === 4) meta.application = v;
        });
      } else if (type === 1) {
        if (!section) { section = { index: 0, interfaces: [] }; meta.sections = 1; }
        const linktype = r16(s), snaplen = r32(s + 4);
        const iface = { id: meta.interfaces.length, section: section.index, localId: section.interfaces.length, linktype, linkName: LINKTYPES[linktype] || `link type ${linktype}`, snaplen, tsResolution: 'us', tsDiv: 1e6, tsOffset: 0, fcsLen: 0, name: '', description: '' };
        options(s + 8, bodyEnd, (code, p, l) => {
          if (code === 2) iface.name = utf8(b, p, p + l);
          else if (code === 3) iface.description = utf8(b, p, p + l);
          else if (code === 1) meta.comments.push({ where: `interface ${iface.id}`, text: utf8(b, p, p + l) });
          else if (code === 9 && l >= 1) {
            const v = b[p];
            if (v & 0x80) { iface.tsDiv = Math.pow(2, v & 0x7f); iface.tsResolution = `2^-${v & 0x7f} s`; }
            else { iface.tsDiv = Math.pow(10, v); iface.tsResolution = v === 6 ? 'us' : v === 9 ? 'ns' : v === 3 ? 'ms' : `10^-${v} s`; }
          } else if (code === 14 && l >= 8) {
            iface.tsOffset = le ? u32le(b, p) + u32le(b, p + 4) * 4294967296 : u32be(b, p) * 4294967296 + u32be(b, p + 4);
          } else if (code === 13 && l >= 1) iface.fcsLen = b[p];
        });
        section.interfaces.push(iface);
        meta.interfaces.push(iface);
      } else if (type === 6 || type === 2) {
        const localId = type === 6 ? r32(s) : r16(s);
        const tsHigh = r32(s + 4), tsLow = r32(s + 8), caplen = r32(s + 12), origlen = r32(s + 16);
        const ds = s + 20;
        let de = ds + caplen;
        let fileTruncated = false;
        if (de > bodyEnd) { fileTruncated = true; meta.warnings.push(`Packet #${no + 1}: captured length ${caplen} exceeds its block; using ${Math.max(0, bodyEnd - ds)} byte(s).`); de = Math.max(ds, bodyEnd); }
        const iface = section && section.interfaces[localId];
        if (!iface) meta.warnings.push(`Packet #${no + 1} refers to undefined interface ${localId}.`);
        let comment = '';
        if (!fileTruncated) options(ds + ((caplen + 3) & ~3), bodyEnd, (code, p, l) => { if (code === 1) comment += (comment ? ' | ' : '') + utf8(b, p, p + l); });
        no++;
        const div = iface ? iface.tsDiv : 1e6;
        let secs, tsNs;
        if (div <= 1e6) {
          const ticks = tsHigh * 4294967296 + tsLow;
          secs = Math.floor(ticks / div);
          tsNs = Math.round((ticks - secs * div) * 1e9 / div);
        } else {
          const ticks = (BigInt(tsHigh) << 32n) | BigInt(tsLow);
          const bd = BigInt(div);
          secs = Number(ticks / bd);
          tsNs = Math.round(Number(ticks % bd) * 1e9 / div);
        }
        const tsSec = secs + (iface ? iface.tsOffset : 0);
        lastSec = tsSec; lastNs = tsNs;
        const fcs = iface ? iface.fcsLen : 0;
        const end = fcs && de - ds >= fcs ? de - fcs : de;
        if (comment) meta.comments.push({ where: `packet ${no}`, text: comment });
        cb({ no, tsSec, tsNs, ts: tsSec + tsNs / 1e9, linktype: iface ? iface.linktype : 1, data: b.subarray(ds, end), caplen: de - ds, origlen, iface: iface ? iface.id : -1, comment, snapCut: origlen > caplen, fileTruncated });
      } else if (type === 3) {
        const origlen = r32(s);
        const iface = section && section.interfaces[0];
        const ds = s + 4;
        let caplen = Math.min(origlen, bodyEnd - ds);
        if (iface && iface.snaplen) caplen = Math.min(caplen, iface.snaplen);
        no++;
        // Simple Packet Blocks carry no timestamp: inherit the previous packet's time for ordering only
        cb({ no, tsSec: lastSec, tsNs: lastNs, ts: lastSec + lastNs / 1e9, linktype: iface ? iface.linktype : 1, data: b.subarray(ds, ds + Math.max(0, caplen)), caplen, origlen, iface: iface ? iface.id : -1, comment: '', snapCut: origlen > caplen, fileTruncated: false, noTimestamp: true });
      } else if (type === 4) {
        let p = s;
        while (p + 4 <= bodyEnd) {
          const rt = r16(p), rl = r16(p + 2);
          if (rt === 0) break;
          meta.nameRecords++;
          p += 4 + ((rl + 3) & ~3);
        }
      } else if (type === 5) {
        meta.stats.push({ iface: r32(s), offset: o });
      } else if (type === 0x0a) {
        const st = r32(s), sl = r32(s + 4);
        meta.secrets.push({ type: DSB_TYPES[st] || `type 0x${st.toString(16)}`, length: sl, offset: o });
      } else if (type === 0x0bad || type === 0x40000bad) {
        meta.warnings.push(`Custom block (PEN ${r32(s)}) at offset ${o} skipped.`);
      }
    } catch (e) {
      meta.warnings.push(`Error in block at offset ${o}: ${e.message}`);
    }
    o = blockEnd;
  }
  meta.packets = no;
}

function resyncPcapng(b, from, r32, n) {
  let p = (from + 3) & ~3;
  for (; p + 12 <= n; p += 4) {
    const t = r32(p);
    if (!KNOWN_BLOCKS.has(t) && u32be(b, p) !== 0x0a0d0d0a) continue;
    const l = r32(p + 4);
    if (l < 12 || l % 4 || p + l > n) continue;
    if (r32(p + l - 4) === l) return p;
  }
  return -1;
}

function readSnoop(b, meta, cb) {
  const version = u32be(b, 8), dl = u32be(b, 12);
  const map = { 4: 1, 8: 1 };
  const linktype = map[dl] !== undefined ? map[dl] : 1;
  meta.version = String(version);
  meta.variant = 'snoop';
  meta.interfaces.push({ id: 0, linktype, linkName: LINKTYPES[linktype], snaplen: 0, tsResolution: 'us', name: '' });
  if (map[dl] === undefined) meta.warnings.push(`snoop datalink ${dl} not supported; decoding as Ethernet.`);
  let o = 16, no = 0;
  while (o + 24 <= b.length) {
    const orig = u32be(b, o), incl = u32be(b, o + 4), rec = u32be(b, o + 8);
    const sec = u32be(b, o + 16), usec = u32be(b, o + 20);
    if (rec < 24 || incl > rec - 24 + 4) { meta.warnings.push(`Corrupt snoop record at offset ${o}.`); break; }
    const ds = o + 24;
    const de = Math.min(ds + incl, b.length);
    if (ds + incl > b.length) meta.warnings.push(`Last packet (#${no + 1}) truncated.`);
    no++;
    cb({ no, tsSec: sec, tsNs: usec * 1000, ts: sec + usec / 1e6, linktype, data: b.subarray(ds, de), caplen: de - ds, origlen: orig, iface: 0, comment: '', snapCut: orig > incl, fileTruncated: ds + incl > b.length });
    o += rec;
  }
  if (o < b.length && o + 24 > b.length) meta.warnings.push(`${b.length - o} trailing byte(s) ignored.`);
  meta.packets = no;
}

// --- writers ---------------------------------------------------------------
// Writes classic nanosecond pcap when all packets share one link type, pcapng otherwise.
export function writeCapture(packets) {
  const lts = [...new Set(packets.map((p) => p.linktype))];
  if (lts.length <= 1) {
    const lt = lts.length ? lts[0] : 1;
    let total = 24;
    for (const p of packets) total += 16 + p.data.length;
    const out = new Uint8Array(total);
    const dv = new DataView(out.buffer);
    dv.setUint32(0, 0xa1b23c4d, true); dv.setUint16(4, 2, true); dv.setUint16(6, 4, true);
    dv.setUint32(16, 262144, true); dv.setUint32(20, lt, true);
    let o = 24;
    for (const p of packets) {
      dv.setUint32(o, p.tsSec >>> 0, true); dv.setUint32(o + 4, p.tsNs >>> 0, true);
      dv.setUint32(o + 8, p.data.length, true); dv.setUint32(o + 12, Math.max(p.origlen, p.data.length), true);
      out.set(p.data, o + 16);
      o += 16 + p.data.length;
    }
    return out;
  }
  const ifIdx = new Map(lts.map((l, i) => [l, i]));
  const parts = [];
  const shb = new Uint8Array(28); const sdv = new DataView(shb.buffer);
  sdv.setUint32(0, 0x0a0d0d0a, true); sdv.setUint32(4, 28, true); sdv.setUint32(8, 0x1a2b3c4d, true);
  sdv.setUint16(12, 1, true); sdv.setUint16(14, 0, true); sdv.setInt32(16, -1, true); sdv.setInt32(20, -1, true); sdv.setUint32(24, 28, true);
  parts.push(shb);
  for (const lt of lts) {
    const idb = new Uint8Array(32); const d = new DataView(idb.buffer);
    d.setUint32(0, 1, true); d.setUint32(4, 32, true); d.setUint16(8, lt, true); d.setUint32(12, 262144, true);
    d.setUint16(16, 9, true); d.setUint16(18, 1, true); idb[20] = 9; d.setUint32(28, 32, true);
    parts.push(idb);
  }
  for (const p of packets) {
    const pad = (p.data.length + 3) & ~3;
    const len = 32 + pad;
    const e = new Uint8Array(len); const d = new DataView(e.buffer);
    const ticks = BigInt(p.tsSec) * 1000000000n + BigInt(p.tsNs);
    d.setUint32(0, 6, true); d.setUint32(4, len, true); d.setUint32(8, ifIdx.get(p.linktype), true);
    d.setUint32(12, Number(ticks >> 32n), true); d.setUint32(16, Number(ticks & 0xffffffffn), true);
    d.setUint32(20, p.data.length, true); d.setUint32(24, Math.max(p.origlen, p.data.length), true);
    e.set(p.data, 28); d.setUint32(len - 4, len, true);
    parts.push(e);
  }
  let total = 0; for (const x of parts) total += x.length;
  const out = new Uint8Array(total); let o = 0;
  for (const x of parts) { out.set(x, o); o += x.length; }
  return out;
}
