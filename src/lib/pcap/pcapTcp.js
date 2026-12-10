// TCP stream reassembly (receiver model: in-order delivery with an out-of-order
// queue, retransmissions dropped, overlaps first-wins with conflict detection)
// and UDP flow tracking. Payloads are kept as subarray views of the input.

const WELL_KNOWN = 1024;

function sideKey(ip, port) { return `${ip}|${port}`; }

export class FlowTracker {
  constructor() {
    this.tcp = [];
    this.udp = [];
    this.tcpByKey = new Map();
    this.udpByKey = new Map();
  }

  // d: decoded packet with d.ip and d.tcp ; pkt: reader packet
  addTcp(d, pkt) {
    const ip = d.ip, t = d.tcp;
    const sk = sideKey(ip.src, t.sport), dk = sideKey(ip.dst, t.dport);
    const key = sk < dk ? `${sk}#${dk}` : `${dk}#${sk}`;
    const syn = (t.flags & 2) !== 0, ack = (t.flags & 16) !== 0, fin = (t.flags & 1) !== 0, rst = (t.flags & 4) !== 0;
    let st = this.tcpByKey.get(key);
    if (st && syn && !ack) {
      const cds = st.dirs[0];
      const isClient = st.client === sk;
      const ended = st.finSeen[0] || st.finSeen[1] || st.rst;
      if (ended && !(isClient && cds.isn === t.seq)) st = null;
      else if (isClient && cds.isn !== null && cds.isn !== t.seq) st = null;
    }
    if (!st) {
      let clientIsSrc;
      if (syn && !ack) clientIsSrc = true;
      else if (syn && ack) clientIsSrc = false;
      else if (t.dport < WELL_KNOWN && t.sport >= WELL_KNOWN) clientIsSrc = true;
      else if (t.sport < WELL_KNOWN && t.dport >= WELL_KNOWN) clientIsSrc = false;
      else clientIsSrc = t.sport > t.dport || t.sport === t.dport;
      st = {
        index: this.tcp.length, key,
        client: clientIsSrc ? sk : dk,
        cip: clientIsSrc ? ip.src : ip.dst, cport: clientIsSrc ? t.sport : t.dport,
        sip: clientIsSrc ? ip.dst : ip.src, sport: clientIsSrc ? t.dport : t.sport,
        ipver: ip.ver, tunnel: d.tunnel || '', vlan: d.vlan ? d.vlan.slice() : null,
        firstTs: pkt.ts, lastTs: pkt.ts, firstFrame: pkt.no, lastFrame: pkt.no,
        packets: [0, 0], bytes: [0, 0], wire: [0, 0],
        synSeen: false, synAckSeen: false, finSeen: [false, false], rst: false,
        dirs: [newDir(), newDir()], chunks: [], retrans: 0, overlaps: 0, conflicts: [], gaps: [],
        frames: [], app: null,
      };
      this.tcp.push(st);
      this.tcpByKey.set(key, st);
    }
    const dir = st.client === sk ? 0 : 1;
    st.packets[dir]++; st.wire[dir] += pkt.origlen; st.lastTs = pkt.ts; st.lastFrame = pkt.no;
    if (syn && !ack) st.synSeen = true;
    if (syn && ack) st.synAckSeen = true;
    if (fin) st.finSeen[dir] = true;
    if (rst) st.rst = true;
    const ds = st.dirs[dir];
    if (syn) { ds.isn = t.seq; ds.base = (t.seq + 1) >>> 0; ds.next = 0; }
    else if (ds.base === null) { ds.isn = null; ds.base = t.seq; ds.next = 0; }
    const len = t.payload.length;
    if (len > 0) {
      st.bytes[dir] += len;
      // data carried in a SYN (TCP Fast Open) starts after the SYN's sequence number
      const start = (((syn ? t.seq + 1 : t.seq) - ds.base) | 0);
      segment(st, dir, ds, start, t.payload, pkt.no, pkt.ts);
    }
    return { stream: st, dir };
  }

  addUdp(d, pkt) {
    const ip = d.ip || d.outerIp, u = d.udp;
    const sk = sideKey(ip.src, u.sport), dk = sideKey(ip.dst, u.dport);
    const key = sk < dk ? `${sk}#${dk}` : `${dk}#${sk}`;
    let f = this.udpByKey.get(key);
    if (!f) {
      let clientIsSrc = true;
      if (u.sport < WELL_KNOWN && u.dport >= WELL_KNOWN) clientIsSrc = false;
      f = {
        index: this.udp.length, key, client: clientIsSrc ? sk : dk,
        cip: clientIsSrc ? ip.src : ip.dst, cport: clientIsSrc ? u.sport : u.dport,
        sip: clientIsSrc ? ip.dst : ip.src, sport: clientIsSrc ? u.dport : u.sport,
        ipver: ip.ver, tunnel: d.tunnel || '',
        firstTs: pkt.ts, lastTs: pkt.ts, firstFrame: pkt.no, lastFrame: pkt.no,
        packets: [0, 0], bytes: [0, 0], wire: [0, 0], chunks: [], app: null,
      };
      this.udp.push(f);
      this.udpByKey.set(key, f);
    }
    const dir = f.client === sk ? 0 : 1;
    f.packets[dir]++; f.wire[dir] += pkt.origlen; f.bytes[dir] += u.payload.length;
    f.lastTs = pkt.ts; f.lastFrame = pkt.no;
    if (u.payload.length) f.chunks.push({ dir, data: u.payload, frame: pkt.no, ts: pkt.ts });
    return { flow: f, dir };
  }

  finish() {
    for (const st of this.tcp) {
      for (let dir = 0; dir < 2; dir++) {
        const ds = st.dirs[dir];
        while (ds.ooo.length) {
          const s = ds.ooo.shift();
          if (s.start + s.data.length <= ds.next) { st.retrans++; continue; }
          if (s.start > ds.next) {
            const missing = s.start - ds.next;
            st.gaps.push({ dir, at: ds.total, bytes: missing, frame: s.frame });
            st.chunks.push({ dir, gap: missing, frame: s.frame, ts: s.ts, offset: ds.total, data: EMPTY });
            ds.next = s.start;
          }
          deliver(st, dir, ds, s.data.subarray(ds.next - s.start), s.frame, s.ts, ds.next);
          ds.next = s.start + s.data.length;
        }
        ds.seqs = null; ds.datas = null;
      }
      st.chunks.sort((a, b) => a.frame - b.frame);
    }
  }
}

const EMPTY = new Uint8Array(0);
function newDir() { return { isn: null, base: null, next: 0, ooo: [], total: 0, offsets: [], frames: [], seqs: [], datas: [] }; }

// Does `data` at relative sequence `start` disagree with bytes already delivered?
function conflicts(ds, start, data) {
  const ovEnd = Math.min(start + data.length, ds.next);
  if (ovEnd <= start || !ds.seqs.length) return false;
  let lo = 0, hi = ds.seqs.length - 1;
  while (lo < hi) { const mid = (lo + hi + 1) >> 1; if (ds.seqs[mid] <= start) lo = mid; else hi = mid - 1; }
  for (let i = lo; i < ds.seqs.length && ds.seqs[i] < ovEnd; i++) {
    const cs = ds.seqs[i], cd = ds.datas[i];
    const a = Math.max(start, cs), z = Math.min(ovEnd, cs + cd.length);
    for (let k = a; k < z; k++) if (cd[k - cs] !== data[k - start]) return true;
  }
  return false;
}

function segment(st, dir, ds, start, data, frame, ts) {
  const end = start + data.length;
  if (end <= ds.next) {
    st.retrans++;
    if (conflicts(ds, start, data)) st.conflicts.push({ dir, frame, offset: start });
    return;
  }
  if (start > ds.next) {
    // out of order: queue sorted by start (first arrival kept on equal start)
    let i = ds.ooo.length;
    while (i > 0 && ds.ooo[i - 1].start > start) i--;
    if (i > 0 && ds.ooo[i - 1].start === start) {
      const q = ds.ooo[i - 1];
      st.retrans++;
      const n = Math.min(q.data.length, data.length);
      for (let k = 0; k < n; k++) if (q.data[k] !== data[k]) { st.conflicts.push({ dir, frame, offset: start }); break; }
      if (data.length <= q.data.length) return;
    }
    ds.ooo.splice(i, 0, { start, data, frame, ts });
    return;
  }
  if (start < ds.next) {
    st.overlaps++;
    if (conflicts(ds, start, data)) st.conflicts.push({ dir, frame, offset: start });
  }
  deliver(st, dir, ds, data.subarray(ds.next - start), frame, ts, ds.next);
  ds.next = end;
  // drain queue
  while (ds.ooo.length && ds.ooo[0].start <= ds.next) {
    const s = ds.ooo.shift();
    const se = s.start + s.data.length;
    if (se <= ds.next) { st.retrans++; if (conflicts(ds, s.start, s.data)) st.conflicts.push({ dir, frame: s.frame, offset: s.start }); continue; }
    if (s.start < ds.next && conflicts(ds, s.start, s.data)) st.conflicts.push({ dir, frame: s.frame, offset: s.start });
    deliver(st, dir, ds, s.data.subarray(ds.next - s.start), frame, ts, ds.next);
    ds.next = se;
  }
}

function deliver(st, dir, ds, data, frame, ts, seq) {
  if (!data.length) return;
  st.chunks.push({ dir, data, frame, ts, offset: ds.total });
  ds.offsets.push(ds.total); ds.frames.push(frame); ds.seqs.push(seq); ds.datas.push(data);
  ds.total += data.length;
}


// Concatenate one direction of a stream (gaps omitted).
export function dirData(st, dir) {
  const total = st.dirs ? st.dirs[dir].total : st.chunks.filter((c) => c.dir === dir).reduce((n, c) => n + c.data.length, 0);
  let single = null, count = 0;
  for (const c of st.chunks) if (c.dir === dir && c.data.length) { single = c.data; count++; }
  if (count === 1) return single;
  const out = new Uint8Array(total);
  let o = 0;
  for (const c of st.chunks) if (c.dir === dir && c.data.length) { out.set(c.data, o); o += c.data.length; }
  return o === total ? out : out.subarray(0, o);
}

// Frame number that delivered byte `offset` of direction `dir`.
export function frameAt(st, dir, offset) {
  const ds = st.dirs[dir];
  const offs = ds.offsets;
  if (!offs.length) return st.firstFrame;
  let lo = 0, hi = offs.length - 1;
  while (lo < hi) {
    const mid = (lo + hi + 1) >> 1;
    if (offs[mid] <= offset) lo = mid; else hi = mid - 1;
  }
  return ds.frames[lo];
}
