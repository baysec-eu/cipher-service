// Protocol summaries: SSH (banners, KEXINIT, HASSH), DHCP, SMB1/2/3, Kerberos,
// LDAP, FTP (+ data channel mapping), SMTP/POP3 (mail objects), IMAP, Telnet,
// SNMP, NTP, SIP, Modbus/TCP, DNP3, S7comm, TFTP.
// Summaries only: no authentication material is extracted or printed. Where a
// protocol authenticates in cleartext, only the fact is recorded (cleartextAuth).
import { hassh as npHassh, hasshServer as npHasshServer } from '../networking/netparse.js';
import { readTLV } from '../binary/derReader.js';
import { bytesToHex } from '../binary/binUtils.js';
import { u16, u32, ip4str, macstr } from './pcapDecode.js';
import { dirData, frameAt } from './pcapTcp.js';
import { streamRanges, nulMask, MASK } from './pcapRedact.js';

// Direction buffer with authentication material replaced by NUL bytes (same length, same offsets).
export function maskedDir(st, dir) {
  if (!st._masked) {
    const r = streamRanges(st, (d) => dirData(st, d));
    st._masked = [nulMask(dirData(st, 0), r[0]), nulMask(dirData(st, 1), r[1])];
  }
  return st._masked[dir];
}
function atext(b, s, e) { return ascii(b, s, e).replace(/\0+/g, MASK); }

const u16le = (b, o) => b[o] | (b[o + 1] << 8);
const u32le = (b, o) => (b[o] | (b[o + 1] << 8) | (b[o + 2] << 16) | (b[o + 3] << 24)) >>> 0;
function ascii(b, s, e) { let o = ''; for (let i = s; i < e && i < b.length; i++) o += String.fromCharCode(b[i]); return o; }
function utf16le(b, s, e) { let o = ''; for (let i = s; i + 1 < e && i + 1 < b.length; i += 2) o += String.fromCharCode(u16le(b, i)); return o; }
function pickKv(text, label) { const m = text.match(new RegExp(`^${label}\\s*: (.*)$`, 'm')); return m ? m[1].trim() : ''; }

// Split a direction buffer into lines with their byte offsets.
function lines(b, max = Infinity) {
  const out = [];
  let s = 0;
  for (let i = 0; i < b.length && out.length < max; i++) {
    if (b[i] === 10) { out.push({ text: atext(b, s, i).replace(/\r$/, ''), offset: s, end: i + 1 }); s = i + 1; }
  }
  if (s < b.length && out.length < max) out.push({ text: atext(b, s, b.length), offset: s, end: b.length, partial: true });
  return out;
}

// --- SSH -------------------------------------------------------------------
export function parseSsh(st) {
  const r = { client: {}, server: {} };
  for (let dir = 0; dir < 2; dir++) {
    const b = dirData(st, dir);
    const side = dir === 0 ? r.client : r.server;
    let o = 0;
    // banner (may be preceded by other lines on the server side)
    for (let g = 0; g < 20 && o < b.length; g++) {
      let e = o; while (e < b.length && b[e] !== 10 && e - o < 512) e++;
      const line = ascii(b, o, e).replace(/\r$/, '');
      o = e + 1;
      if (line.startsWith('SSH-')) { side.banner = line; side.bannerFrame = frameAt(st, dir, o - 1); break; }
    }
    if (!side.banner) continue;
    // binary packets until KEXINIT
    for (let g = 0; g < 4 && o + 6 <= b.length; g++) {
      const len = u32(b, o), pad = b[o + 4];
      if (len < 5 || len > 262144 || o + 4 + len > b.length) break;
      const payload = b.subarray(o + 5, o + 4 + len - pad);
      if (payload[0] === 20) {
        try {
          const hex = bytesToHex(payload);
          if (dir === 0) { const t = npHassh(hex); side.hassh = pickKv(t, 'hassh'); side.hasshAlgorithms = pickKv(t, 'hasshAlgorithms'); }
          else { const t = npHasshServer(hex); side.hasshServer = pickKv(t, 'hasshServer'); side.hasshServerAlgorithms = pickKv(t, 'hasshServerAlgorithms'); }
          side.kexinit = parseKexLists(payload);
          side.kexFrame = frameAt(st, dir, o);
        } catch (e) { side.error = `KEXINIT parse failed: ${e.message}`; }
        break;
      }
      o += 4 + len;
    }
  }
  return r;
}

function parseKexLists(p) {
  const names = ['kex', 'hostKey', 'encC2S', 'encS2C', 'macC2S', 'macS2C', 'compC2S', 'compS2C'];
  const out = {};
  let o = 17;
  for (const n of names) {
    if (o + 4 > p.length) break;
    const l = u32(p, o); o += 4;
    out[n] = ascii(p, o, o + l); o += l;
  }
  return out;
}

// --- DHCP ------------------------------------------------------------------
const DHCP_TYPES = { 1: 'DISCOVER', 2: 'OFFER', 3: 'REQUEST', 4: 'DECLINE', 5: 'ACK', 6: 'NAK', 7: 'RELEASE', 8: 'INFORM' };
export function parseDhcp(p) {
  if (p.length < 240 || u32(p, 236) !== 0x63825363) return null;
  const d = { op: p[0], xid: u32(p, 4).toString(16).padStart(8, '0'), ciaddr: ip4str(p, 12), yiaddr: ip4str(p, 16), siaddr: ip4str(p, 20), chaddr: p[1] === 1 && p[2] === 6 ? macstr(p, 28) : bytesToHex(p.subarray(28, 28 + Math.min(16, p[2]))) };
  let o = 240;
  while (o < p.length) {
    const c = p[o];
    if (c === 255) break;
    if (c === 0) { o++; continue; }
    if (o + 2 > p.length) break;
    const l = p[o + 1], v = p.subarray(o + 2, Math.min(p.length, o + 2 + l));
    switch (c) {
      case 53: d.type = DHCP_TYPES[v[0]] || `type ${v[0]}`; break;
      case 12: d.hostname = ascii(v, 0, v.length); break;
      case 60: d.vendorClass = ascii(v, 0, v.length); break;
      case 55: d.paramList = [...v].join(','); break;
      case 50: if (l === 4) d.requestedIp = ip4str(v, 0); break;
      case 54: if (l === 4) d.serverId = ip4str(v, 0); break;
      case 51: if (l === 4) d.leaseTime = u32(v, 0); break;
      case 3: if (l >= 4) d.router = ip4str(v, 0); break;
      case 6: { const a = []; for (let i = 0; i + 4 <= l; i += 4) a.push(ip4str(v, i)); d.dns = a.join(' '); break; }
      case 15: d.domain = ascii(v, 0, v.length); break;
      case 81: if (l > 3) d.fqdn = ascii(v, 3, v.length); break;
      case 61: d.clientId = bytesToHex(v); break;
      default: break;
    }
    o += 2 + l;
  }
  return d;
}

// --- SMB -------------------------------------------------------------------
const SMB2_CMDS = ['NEGOTIATE', 'SESSION_SETUP', 'LOGOFF', 'TREE_CONNECT', 'TREE_DISCONNECT', 'CREATE', 'CLOSE', 'FLUSH', 'READ', 'WRITE', 'LOCK', 'IOCTL', 'CANCEL', 'ECHO', 'QUERY_DIRECTORY', 'CHANGE_NOTIFY', 'QUERY_INFO', 'SET_INFO', 'OPLOCK_BREAK'];
const SMB1_CMDS = { 0x72: 'NEGOTIATE', 0x73: 'SESSION_SETUP_ANDX', 0x75: 'TREE_CONNECT_ANDX', 0xa2: 'NT_CREATE_ANDX', 0x25: 'TRANSACTION', 0x32: 'TRANSACTION2', 0x2e: 'READ_ANDX', 0x2f: 'WRITE_ANDX', 0x04: 'CLOSE', 0x71: 'TREE_DISCONNECT', 0x74: 'LOGOFF_ANDX', 0xa0: 'NT_TRANSACT', 0x2b: 'ECHO' };
const DIALECTS = { 0x0202: '2.0.2', 0x0210: '2.1', 0x0222: '2.2.2', 0x0224: '2.2.4', 0x0300: '3.0', 0x0302: '3.0.2', 0x0310: '3.1.0', 0x0311: '3.1.1', 0x02ff: '2.???' };
const NT_STATUS = { 0: 'SUCCESS', 0xc0000016: 'MORE_PROCESSING_REQUIRED', 0xc000006d: 'LOGON_FAILURE', 0xc0000022: 'ACCESS_DENIED', 0xc0000034: 'OBJECT_NAME_NOT_FOUND', 0xc00000cc: 'BAD_NETWORK_NAME', 0x80000006: 'NO_MORE_FILES', 0xc0000011: 'END_OF_FILE', 0x00000103: 'PENDING', 0xc000000d: 'INVALID_PARAMETER', 0xc0000035: 'OBJECT_NAME_COLLISION', 0xc0000043: 'SHARING_VIOLATION', 0xc0000072: 'ACCOUNT_DISABLED', 0xc0000064: 'NO_SUCH_USER' };

export function authMechanism(blob) {
  const s = ascii(blob, 0, blob.length);
  const i = s.indexOf('NTLMSSP\0');
  if (i >= 0 && i + 8 < blob.length) return `NTLMSSP ${['', 'NEGOTIATE', 'CHALLENGE', 'AUTHENTICATE'][blob[i + 8]] || 'message'}`;
  const h = bytesToHex(blob);
  if (h.includes('2a864886f712010202') || h.includes('2a864882f712010202')) return 'Kerberos (SPNEGO)';
  if (h.includes('2b0601050502')) return 'SPNEGO';
  return blob.length ? 'opaque' : 'none';
}

export function parseSmbStream(st) {
  const ev = [];
  const out = { events: ev, dialects: new Set(), trees: new Set(), files: new Set(), pipes: new Set(), auth: new Set(), encrypted: 0, versions: new Set(), carved: [] };
  const pending = new Map(); // messageId -> request info
  const treeNames = new Map();
  const fileIds = new Map(); // fileId hex -> {name, tree}
  const fileData = new Map(); // fileId -> {parts:[{off,data,frame}], name}
  const msgs = [];
  for (let dir = 0; dir < 2; dir++) {
    const b = dirData(st, dir);
    let o = 0;
    while (o + 4 <= b.length) {
      if (b[o] !== 0 && b[o] !== 0x81 && b[o] !== 0x82 && b[o] !== 0x85) break;
      const len = (b[o + 1] << 16) | (b[o + 2] << 8) | b[o + 3];
      const s = o + 4, e = Math.min(b.length, s + len);
      if (b[o] === 0 && e - s >= 4) msgs.push({ dir, frame: frameAt(st, dir, e - 1), msg: b.subarray(s, e) });
      if (s + len > b.length) break;
      o = s + len;
    }
  }
  msgs.sort((a, b2) => a.frame - b2.frame || a.dir - b2.dir);
  for (const { dir, frame, msg } of msgs) {
    const id = ascii(msg, 1, 4);
    if (msg[0] === 0xfe && id === 'SMB') { out.versions.add('SMB2/3'); smb2(msg, dir, frame, ev, out, pending, treeNames, fileIds, fileData); }
    else if (msg[0] === 0xff && id === 'SMB') { out.versions.add('SMB1'); smb1(msg, dir, frame, ev, out); }
    else if (msg[0] === 0xfd && id === 'SMB') { out.versions.add('SMB3 (encrypted)'); out.encrypted++; ev.push({ frame, dir, cmd: 'TRANSFORM (encrypted)' }); }
    else if (msg[0] === 0xfc && id === 'SMB') ev.push({ frame, dir, cmd: 'COMPRESSION_TRANSFORM' });
  }
  ev.sort((a, b2) => a.frame - b2.frame);
  for (const [fid, f] of fileData) {
    const size = f.parts.reduce((m, p) => Math.max(m, p.off + p.data.length), 0);
    if (!size) continue;
    const buf = new Uint8Array(size);
    const cov = [];
    for (const p of f.parts) { buf.set(p.data, p.off); cov.push([p.off, p.off + p.data.length]); }
    cov.sort((a, b2) => a[0] - b2[0]);
    let covered = 0, cur = -1;
    for (const [a, z] of cov) { if (a > cur) { covered += z - a; cur = z; } else if (z > cur) { covered += z - cur; cur = z; } }
    const info = fileIds.get(fid) || {};
    out.carved.push({ name: info.name || `fileid-${fid.slice(0, 8)}`, data: buf, frame: f.parts[0].frame, op: f.op, complete: covered === size, missing: size - covered, endOfFile: info.eof });
  }
  return out;
}

function smb2(m, dir, frame, ev, out, pending, treeNames, fileIds, fileData) {
  let base = 0;
  for (let guard = 0; guard < 32 && base + 64 <= m.length; guard++) {
    const status = u32le(m, base + 8), cmd = u16le(m, base + 12), flags = u32le(m, base + 16), next = u32le(m, base + 20);
    const mid = u32le(m, base + 24) + u32le(m, base + 28) * 4294967296;
    const isResp = (flags & 1) === 1;
    const treeId = u32le(m, base + 36);
    const body = base + 64;
    const end = next ? Math.min(m.length, base + next) : m.length;
    const e = { frame, dir, cmd: SMB2_CMDS[cmd] || `cmd ${cmd}`, response: isResp };
    if (isResp) e.status = NT_STATUS[status] !== undefined ? NT_STATUS[status] : `0x${status.toString(16).padStart(8, '0')}`;
    const req = isResp ? pending.get(mid) : null;
    try {
      if (cmd === 0) {
        if (!isResp && body + 36 <= end) {
          const n = u16le(m, body + 2); const ds = [];
          for (let i = 0; i < n && body + 36 + i * 2 + 2 <= end; i++) ds.push(DIALECTS[u16le(m, body + 36 + i * 2)] || `0x${u16le(m, body + 36 + i * 2).toString(16)}`);
          e.detail = `offered dialects ${ds.join(', ')}`;
        } else if (isResp && body + 6 <= end) {
          const dr = u16le(m, body + 4); e.detail = `selected dialect ${DIALECTS[dr] || `0x${dr.toString(16)}`}`; out.dialects.add(DIALECTS[dr] || `0x${dr.toString(16)}`);
        }
      } else if (cmd === 1) {
        const so = isResp ? u16le(m, body + 4) : u16le(m, body + 12), sl = isResp ? u16le(m, body + 6) : u16le(m, body + 14);
        if (so && base + so + sl <= m.length) { const mech = authMechanism(m.subarray(base + so, base + so + sl)); e.detail = `security blob: ${mech}`; out.auth.add(mech.replace(/ (NEGOTIATE|CHALLENGE|AUTHENTICATE)$/, '')); }
      } else if (cmd === 3 && !isResp) {
        const po = u16le(m, body + 4), pl = u16le(m, body + 6);
        const path = utf16le(m, base + po, base + po + pl);
        e.detail = path; out.trees.add(path);
        pending.set(mid, { cmd, path });
      } else if (cmd === 3 && isResp && req) {
        treeNames.set(treeId, req.path); e.detail = req.path;
      } else if (cmd === 5 && !isResp) {
        const no = u16le(m, body + 44), nl = u16le(m, body + 46);
        const name = nl ? utf16le(m, base + no, base + no + nl) : '';
        const tree = treeNames.get(treeId) || '';
        e.detail = `${tree ? tree + '\\' : ''}${name || '(share root)'}`;
        if (/\\IPC\$$/i.test(tree)) { if (name) out.pipes.add(name); e.pipe = true; }
        else if (name) out.files.add(e.detail);
        pending.set(mid, { cmd, name: e.detail });
      } else if (cmd === 5 && isResp && req && body + 80 <= end && status === 0) {
        const fid = bytesToHex(m.subarray(body + 64, body + 80));
        const eof = u32le(m, body + 48) + u32le(m, body + 52) * 4294967296;
        fileIds.set(fid, { name: req.name, eof });
        e.detail = req.name;
      } else if (cmd === 8 && !isResp && body + 32 <= end) {
        const length = u32le(m, body + 4), off = u32le(m, body + 8) + u32le(m, body + 12) * 4294967296;
        const fid = bytesToHex(m.subarray(body + 16, body + 32));
        pending.set(mid, { cmd, fid, off, length });
        e.detail = `${(fileIds.get(fid) || {}).name || fid} offset ${off} length ${length}`;
      } else if (cmd === 8 && isResp && req && status === 0) {
        const doff = m[body + 2], dl = u32le(m, body + 4);
        const data = m.subarray(base + doff, Math.min(m.length, base + doff + dl));
        addPart(fileData, req.fid, req.off, data, frame, 'read');
        e.detail = `${(fileIds.get(req.fid) || {}).name || req.fid} ${data.length} byte(s) at offset ${req.off}`;
      } else if (cmd === 9 && !isResp && body + 32 <= end) {
        const doff = u16le(m, body + 2), dl = u32le(m, body + 4), off = u32le(m, body + 8) + u32le(m, body + 12) * 4294967296;
        const fid = bytesToHex(m.subarray(body + 16, body + 32));
        const data = m.subarray(base + doff, Math.min(m.length, base + doff + dl));
        addPart(fileData, fid, off, data, frame, 'write');
        e.detail = `${(fileIds.get(fid) || {}).name || fid} ${data.length} byte(s) at offset ${off}`;
      } else if (cmd === 11 && !isResp && body + 8 <= end) {
        e.detail = `ctl code 0x${u32le(m, body + 4).toString(16)}`;
      }
    } catch (err) { e.detail = `parse error: ${err.message}`; }
    if (isResp) pending.delete(mid);
    ev.push(e);
    if (!next) break;
    base += next;
  }
}

function addPart(fileData, fid, off, data, frame, op) {
  let f = fileData.get(fid);
  if (!f) { f = { parts: [], op }; fileData.set(fid, f); }
  f.parts.push({ off, data, frame });
}

function smb1(m, dir, frame, ev, out) {
  if (m.length < 33) return;
  const cmd = m[4], status = u32le(m, 5), flags = m[9];
  const isResp = (flags & 0x80) !== 0;
  const e = { frame, dir, cmd: SMB1_CMDS[cmd] || `cmd 0x${cmd.toString(16)}`, response: isResp };
  if (isResp) e.status = NT_STATUS[status] !== undefined ? NT_STATUS[status] : `0x${status.toString(16)}`;
  const wc = m[32];
  const bcOff = 33 + wc * 2;
  if (bcOff + 2 <= m.length) {
    const bc = u16le(m, bcOff);
    const data = m.subarray(bcOff + 2, Math.min(m.length, bcOff + 2 + bc));
    if (cmd === 0x72 && !isResp) {
      const ds = ascii(data, 0, data.length).split('\x02').map((x) => x.replace(/\0/g, '')).filter(Boolean);
      e.detail = `offered dialects ${ds.join(', ')}`;
      for (const d of ds) out.dialects.add(d);
    } else if (cmd === 0x73) {
      e.detail = `security blob: ${authMechanism(data)}`;
    } else if (cmd === 0x75 && !isResp) {
      const unicode = (u16le(m, 10) & 0x8000) !== 0;
      let start = wc >= 4 ? u16le(m, 33 + 6) : 0;
      if (unicode && ((bcOff + 2 + start) & 1)) start++;
      const t = unicode ? utf16le(data, start, data.length) : ascii(data, start, data.length);
      const path = t.split('\0')[0];
      if (path) { e.detail = path; out.trees.add(path); }
    } else if (cmd === 0xa2 && !isResp) {
      const unicode = (u16le(m, 10) & 0x8000) !== 0;
      const name = (unicode ? utf16le(data, 1, data.length) : ascii(data, 0, data.length)).split('\0')[0];
      if (name) { e.detail = name; out.files.add(name); }
    }
  }
  ev.push(e);
}

// --- BER helpers -------------------------------------------------------------
function kids(b, node) {
  const out = [];
  let p = node.cs;
  while (p < node.ce) { const c = readTLV(b, p, node.ce); if (!c || c.end <= p) break; out.push(c); p = c.end; }
  return out;
}
function ctx(b, list, n) { return list.find((c) => c.cls === 2 && c.num === n); }
function intOf(b, node) { if (!node) return null; let v = 0; for (let i = node.cs; i < node.ce; i++) v = v * 256 + b[i]; if (node.ce > node.cs && b[node.cs] & 0x80) v -= Math.pow(256, node.ce - node.cs); return v; }
function strOf(b, node) { return node ? ascii(b, node.cs, node.ce) : ''; }
function inner(b, node) { return node ? readTLV(b, node.cs, node.ce) : null; }

// --- Kerberos ----------------------------------------------------------------
export const KRB_ETYPES = { 1: 'des-cbc-crc', 2: 'des-cbc-md4', 3: 'des-cbc-md5', 16: 'des3-cbc-sha1', 17: 'aes128-cts-hmac-sha1-96', 18: 'aes256-cts-hmac-sha1-96', 19: 'aes128-cts-hmac-sha256-128', 20: 'aes256-cts-hmac-sha384-192', 23: 'rc4-hmac', 24: 'rc4-hmac-exp', 25: 'camellia128-cts-cmac', 26: 'camellia256-cts-cmac', [-128]: 'rc4-hmac-old', [-135]: 'rc4-hmac-old-exp' };
const KRB_MSG = { 10: 'AS-REQ', 11: 'AS-REP', 12: 'TGS-REQ', 13: 'TGS-REP', 14: 'AP-REQ', 15: 'AP-REP', 30: 'KRB-ERROR' };
const KRB_ERR = { 6: 'KDC_ERR_C_PRINCIPAL_UNKNOWN', 7: 'KDC_ERR_S_PRINCIPAL_UNKNOWN', 12: 'KDC_ERR_POLICY', 14: 'KDC_ERR_ETYPE_NOSUPP', 18: 'KDC_ERR_CLIENT_REVOKED', 23: 'KDC_ERR_KEY_EXPIRED', 24: 'KDC_ERR_PREAUTH_FAILED', 25: 'KDC_ERR_PREAUTH_REQUIRED', 32: 'KRB_AP_ERR_TKT_EXPIRED', 37: 'KRB_AP_ERR_SKEW', 41: 'KRB_AP_ERR_MODIFIED', 52: 'KRB_ERR_RESPONSE_TOO_BIG', 68: 'KDC_ERR_WRONG_REALM' };
const PA_TYPES = { 1: 'PA-TGS-REQ', 2: 'PA-ENC-TIMESTAMP', 3: 'PA-PW-SALT', 11: 'PA-ETYPE-INFO', 19: 'PA-ETYPE-INFO2', 128: 'PA-PAC-REQUEST', 136: 'PA-FX-COOKIE', 138: 'PA-FX-FAST', 149: 'PA-REQ-ENC-PA-REP', 150: 'PA-AS-FRESHNESS', 16: 'PA-PK-AS-REQ', 17: 'PA-PK-AS-REP', 165: 'PA-SUPPORTED-ENCTYPES' };
export const etypeName = (e) => KRB_ETYPES[e] || `etype ${e}`;

function principal(b, node) {
  const seq = inner(b, node); if (!seq) return '';
  const k = kids(b, seq);
  const ns = inner(b, ctx(b, k, 1)); if (!ns) return '';
  return kids(b, ns).map((s) => strOf(b, s)).join('/');
}

export function parseKerberos(b) {
  const app = readTLV(b, 0, b.length);
  if (!app || app.cls !== 1 || !KRB_MSG[app.num]) return null;
  const r = { type: KRB_MSG[app.num] };
  const seq = inner(b, app); if (!seq) return r;
  const k = kids(b, seq);
  try {
    if (app.num === 10 || app.num === 12) {
      const pa = inner(b, ctx(b, k, 3));
      if (pa) r.padata = kids(b, pa).map((p) => { const t = intOf(b, inner(b, ctx(b, kids(b, p), 1))); return PA_TYPES[t] || `PA ${t}`; });
      const body = inner(b, ctx(b, k, 4));
      if (body) {
        const bk = kids(b, body);
        r.realm = strOf(b, inner(b, ctx(b, bk, 2)));
        r.sname = principal(b, ctx(b, bk, 3));
        const et = inner(b, ctx(b, bk, 8));
        if (et) r.etypes = kids(b, et).map((x) => intOf(b, x));
      }
    } else if (app.num === 11 || app.num === 13) {
      r.realm = strOf(b, inner(b, ctx(b, k, 3)));
      const tk = inner(b, ctx(b, k, 5));
      if (tk) {
        const tseq = inner(b, tk);
        const tkk = kids(b, tseq);
        r.ticketRealm = strOf(b, inner(b, ctx(b, tkk, 1)));
        r.sname = principal(b, ctx(b, tkk, 2));
        const enc = inner(b, ctx(b, tkk, 3));
        if (enc) r.ticketEtype = intOf(b, inner(b, ctx(b, kids(b, enc), 0)));
      }
      const ep = inner(b, ctx(b, k, 6));
      if (ep) r.encPartEtype = intOf(b, inner(b, ctx(b, kids(b, ep), 0)));
    } else if (app.num === 30) {
      const ec = intOf(b, inner(b, ctx(b, k, 6)));
      r.error = KRB_ERR[ec] || `error ${ec}`;
      r.realm = strOf(b, inner(b, ctx(b, k, 9)));
      r.sname = principal(b, ctx(b, k, 10));
    }
  } catch (e) { r.warning = e.message; }
  return r;
}

export function parseKerberosStream(st) {
  const out = [];
  for (let dir = 0; dir < 2; dir++) {
    const b = dirData(st, dir);
    let o = 0;
    while (o + 4 <= b.length) {
      const l = u32(b, o) & 0x7fffffff;
      if (l === 0 || o + 4 + l > b.length) break;
      const r = parseKerberos(b.subarray(o + 4, o + 4 + l));
      if (r) out.push({ frame: frameAt(st, dir, o + 3 + l), dir, ...r });
      o += 4 + l;
    }
  }
  return out.sort((a, b2) => a.frame - b2.frame);
}

// --- LDAP --------------------------------------------------------------------
const LDAP_OPS = { 0: 'bindRequest', 1: 'bindResponse', 2: 'unbindRequest', 3: 'searchRequest', 4: 'searchResEntry', 5: 'searchResDone', 6: 'modifyRequest', 7: 'modifyResponse', 8: 'addRequest', 9: 'addResponse', 10: 'delRequest', 11: 'delResponse', 12: 'modDNRequest', 13: 'modDNResponse', 14: 'compareRequest', 15: 'compareResponse', 16: 'abandonRequest', 19: 'searchResRef', 23: 'extendedRequest', 24: 'extendedResponse', 25: 'intermediateResponse' };
const LDAP_RESULTS = { 0: 'success', 1: 'operationsError', 2: 'protocolError', 7: 'authMethodNotSupported', 8: 'strongerAuthRequired', 14: 'saslBindInProgress', 32: 'noSuchObject', 34: 'invalidDNSyntax', 48: 'inappropriateAuthentication', 49: 'invalidCredentials', 50: 'insufficientAccessRights', 53: 'unwillingToPerform' };
const LDAP_EXT = { '1.3.6.1.4.1.1466.20037': 'StartTLS', '1.3.6.1.4.1.4203.1.11.3': 'WhoAmI', '1.3.6.1.4.1.4203.1.11.1': 'PasswordModify' };

export function parseLdapMessages(b) {
  const out = [];
  let o = 0;
  while (o < b.length) {
    const m = readTLV(b, o, b.length);
    if (!m || m.num !== 16 || m.cls !== 0) { if (out.length === 0 && o === 0) return null; break; }
    const k = kids(b, m);
    if (k.length < 2) break;
    const op = k[1];
    const e = { offset: o, messageId: intOf(b, k[0]), op: op.cls === 1 ? (LDAP_OPS[op.num] || `op ${op.num}`) : 'unknown' };
    const ok = kids(b, op);
    if (op.cls === 1) {
      if (op.num === 0) {
        e.version = intOf(b, ok[0]);
        const auth = ok[2];
        if (auth && auth.cls === 2 && auth.num === 0) { e.authMethod = auth.ce > auth.cs ? 'simple' : 'simple (empty password, unauthenticated)'; e.cleartext = auth.ce > auth.cs; }
        else if (auth && auth.cls === 2 && auth.num === 3) { const ak = kids(b, auth); e.authMethod = `SASL ${strOf(b, ak[0])}`; }
      } else if ([1, 5, 7, 9, 11, 13, 15, 24].includes(op.num)) {
        const rc = intOf(b, ok[0]); e.result = LDAP_RESULTS[rc] || `result ${rc}`;
      } else if (op.num === 3) {
        e.base = strOf(b, ok[0]); e.scope = ['base', 'one', 'sub'][intOf(b, ok[1])] || '';
        const attrs = ok[7]; if (attrs) e.attributes = kids(b, attrs).map((x) => strOf(b, x));
      } else if (op.num === 4) {
        e.object = strOf(b, ok[0]);
      } else if (op.num === 23) {
        const oid = strOf(b, ok[0]); e.request = LDAP_EXT[oid] || oid;
      }
    }
    e.end = m.end;
    out.push(e);
    o = m.end;
  }
  return out;
}

export function parseLdapStream(st) {
  const out = [];
  for (let dir = 0; dir < 2; dir++) {
    const b = dirData(st, dir);
    const msgs = parseLdapMessages(b);
    if (!msgs) {
      if (b.length >= 4 && u32(b, 0) > 0 && u32(b, 0) < b.length) out.push({ frame: st.firstFrame, dir, op: 'SASL-wrapped (signed or sealed) traffic' });
      continue;
    }
    for (const m of msgs) out.push({ frame: frameAt(st, dir, m.end - 1), dir, ...m });
  }
  return out.sort((a, b2) => a.frame - b2.frame);
}

// --- SNMP --------------------------------------------------------------------
const SNMP_PDU = { 0: 'get-request', 1: 'get-next-request', 2: 'get-response', 3: 'set-request', 4: 'trap', 5: 'get-bulk-request', 6: 'inform-request', 7: 'snmpV2-trap', 8: 'report' };
export function parseSnmp(b) {
  const m = readTLV(b, 0, b.length);
  if (!m || m.num !== 16) return null;
  const k = kids(b, m);
  if (k.length < 2 || k[0].num !== 2) return null;
  const v = intOf(b, k[0]);
  const r = { version: v === 0 ? 'v1' : v === 1 ? 'v2c' : v === 3 ? 'v3' : `v${v}` };
  if (v === 0 || v === 1) {
    r.communityBased = true;
    const pdu = k[2];
    if (pdu && pdu.cls === 2) r.pdu = SNMP_PDU[pdu.num] || `pdu ${pdu.num}`;
  }
  return r;
}

// --- NTP / SIP / ICS -------------------------------------------------------
export function parseNtp(p) {
  if (p.length < 48) return null;
  const li = p[0] >> 6, vn = (p[0] >> 3) & 7, mode = p[0] & 7;
  if (vn < 1 || vn > 4) return null;
  return { version: vn, mode: ['reserved', 'symmetric active', 'symmetric passive', 'client', 'server', 'broadcast', 'control', 'private'][mode], stratum: p[1], leap: li };
}

export function parseSip(p) {
  const first = ascii(p, 0, Math.min(p.length, 512)).split(/\r?\n/)[0];
  let m = first.match(/^([A-Z]+) (sip:\S+|sips:\S+|tel:\S+) SIP\/2\.0$/);
  const head = ascii(p, 0, Math.min(p.length, 4096));
  const callId = (head.match(/^(?:Call-ID|i):\s*(.+)$/im) || [])[1] || '';
  const ua = (head.match(/^User-Agent:\s*(.+)$/im) || [])[1] || '';
  if (m) return { method: m[1], uri: m[2], callId: callId.trim(), userAgent: ua.trim() };
  m = first.match(/^SIP\/2\.0 (\d{3}) ?(.*)$/);
  if (m) return { status: +m[1], reason: m[2], callId: callId.trim(), userAgent: ua.trim() };
  return null;
}

const MODBUS_FC = { 1: 'Read Coils', 2: 'Read Discrete Inputs', 3: 'Read Holding Registers', 4: 'Read Input Registers', 5: 'Write Single Coil', 6: 'Write Single Register', 8: 'Diagnostics', 15: 'Write Multiple Coils', 16: 'Write Multiple Registers', 23: 'Read/Write Multiple Registers', 43: 'Encapsulated Interface' };
export function parseModbusStream(st) {
  const fc = {};
  for (let dir = 0; dir < 2; dir++) {
    const b = dirData(st, dir);
    let o = 0;
    while (o + 8 <= b.length) {
      const l = u16(b, o + 4);
      if (u16(b, o + 2) !== 0 || l < 2) break;
      const f = b[o + 7];
      const name = `${dir === 0 ? 'request' : 'response'} ${f & 0x80 ? 'exception ' : ''}${MODBUS_FC[f & 0x7f] || `function ${f & 0x7f}`}`;
      fc[name] = (fc[name] || 0) + 1;
      o += 6 + l;
    }
  }
  return fc;
}
export function parseDnp3(b) {
  if (b.length < 10 || b[0] !== 0x05 || b[1] !== 0x64) return null;
  const r = { len: b[2], control: b[3], dst: u16le(b, 4), src: u16le(b, 6) };
  if (b.length >= 13) r.function = b[12];
  return r;
}
export function parseS7Stream(st) {
  const out = {};
  const ROS = { 1: 'Job', 2: 'Ack', 3: 'Ack-Data', 7: 'Userdata' };
  const FN = { 0x04: 'Read Var', 0x05: 'Write Var', 0xf0: 'Setup Communication', 0x1a: 'Request Download', 0x1d: 'Start Upload', 0x28: 'PLC Control', 0x29: 'PLC Stop' };
  for (let dir = 0; dir < 2; dir++) {
    const b = dirData(st, dir);
    let o = 0;
    while (o + 7 <= b.length && b[o] === 3) {
      const l = u16(b, o + 2);
      const cotpLen = b[o + 4];
      const s = o + 5 + cotpLen;
      if (s + 10 < o + l && b[s] === 0x32) {
        const ros = b[s + 1];
        const hdr = ros === 2 || ros === 3 ? 12 : 10;
        const fn = b[s + hdr];
        const k = `${ROS[ros] || `ROSCTR ${ros}`}${fn !== undefined && ros !== 7 ? ' ' + (FN[fn] || `function 0x${fn.toString(16)}`) : ''}`;
        out[k] = (out[k] || 0) + 1;
      } else if (b[o + 5] === 0xe0) out['COTP Connect Request'] = (out['COTP Connect Request'] || 0) + 1;
      else if (b[o + 5] === 0xd0) out['COTP Connect Confirm'] = (out['COTP Connect Confirm'] || 0) + 1;
      if (l < 7) break;
      o += l;
    }
  }
  return out;
}

// --- Line protocols (FTP, SMTP, POP3, IMAP, Telnet) ------------------------
// Each returns { commands: [{frame, dir, text}], cleartextAuth: [{frame, method}], ... }
// Command arguments that carry secrets are never kept: only the verb is stored.
const SECRET_VERBS = new Set(['PASS', 'USER', 'ACCT', 'AUTH', 'APOP', 'LOGIN', 'AUTHENTICATE']);

function verbOnly(text) {
  const v = text.split(' ')[0].toUpperCase();
  return SECRET_VERBS.has(v) ? `${v} ****` : text;
}

export function parseFtp(st) {
  const r = { commands: [], replies: [], cleartextAuth: [], dataPorts: [], tls: false };
  const cl = lines(maskedDir(st, 0));
  const sl = lines(maskedDir(st, 1));
  let lastPort = null;
  const cmdEvents = [];
  for (const l of cl) {
    const frame = frameAt(st, 0, l.offset);
    const verb = l.text.split(' ')[0].toUpperCase();
    const arg = l.text.slice(verb.length + 1);
    if (verb === 'AUTH' && /^(TLS|SSL)/i.test(arg)) r.tls = true;
    if (verb === 'PASS' && !r.tls) r.cleartextAuth.push({ frame, method: 'FTP USER/PASS' });
    r.commands.push({ frame, text: SECRET_VERBS.has(verb) ? verbOnly(l.text) : l.text });
    if (verb === 'PORT') { const n = arg.split(',').map(Number); if (n.length === 6) lastPort = { ip: n.slice(0, 4).join('.'), port: n[4] * 256 + n[5], active: true, frame }; }
    if (verb === 'EPRT') { const p = arg.split(arg[0]); if (p.length >= 4) lastPort = { ip: p[2], port: +p[3], active: true, frame }; }
    if (['RETR', 'STOR', 'STOU', 'APPE', 'LIST', 'NLST', 'MLSD'].includes(verb)) cmdEvents.push({ frame, verb, name: arg, port: null });
    if (r.tls) break;
  }
  for (const l of sl) {
    const frame = frameAt(st, 1, l.offset);
    r.replies.push({ frame, text: l.text });
    let m = l.text.match(/^227 .*?(\d+),(\d+),(\d+),(\d+),(\d+),(\d+)/);
    if (m) r.dataPorts.push({ ip: `${m[1]}.${m[2]}.${m[3]}.${m[4]}`, port: +m[5] * 256 + +m[6], frame, active: false });
    m = l.text.match(/^229 .*\((.)\1\1(\d+)\1\)/);
    if (m) r.dataPorts.push({ ip: st.sip, port: +m[2], frame, active: false });
    if (/^234 /.test(l.text)) { r.tls = true; break; }
  }
  if (lastPort) r.dataPorts.push(lastPort);
  // associate each transfer command with the most recent data port announced before it
  const ports = r.dataPorts.slice().sort((a, b) => a.frame - b.frame);
  for (const c of cmdEvents) {
    let best = null;
    for (const p of ports) if (p.frame <= c.frame + 2) best = p;
    c.port = best;
  }
  r.transfers = cmdEvents;
  return r;
}

function mailHeaders(data) {
  const text = ascii(data, 0, Math.min(data.length, 65536));
  const head = text.split(/\r?\n\r?\n/)[0];
  const get = (n) => { const m = head.match(new RegExp(`^${n}:\\s*(.*(?:\\r?\\n[ \\t].*)*)`, 'im')); return m ? m[1].replace(/\r?\n[ \t]+/g, ' ').trim() : ''; };
  return { subject: get('Subject'), from: get('From'), to: get('To'), date: get('Date') };
}

function dotUnstuff(b) {
  const out = new Uint8Array(b.length);
  let o = 0, bol = true;
  for (let i = 0; i < b.length; i++) {
    if (bol && b[i] === 0x2e && b[i + 1] === 0x2e) { bol = false; continue; }
    out[o++] = b[i];
    bol = b[i] === 10;
  }
  return out.subarray(0, o);
}

function findTerminator(b, from) {
  for (let i = from; i + 4 < b.length + 1; i++) {
    if (b[i] === 0x0d && b[i + 1] === 0x0a && b[i + 2] === 0x2e && b[i + 3] === 0x0d && b[i + 4] === 0x0a) return i + 2;
    if (i === from && b[i] === 0x2e && b[i + 1] === 0x0d && b[i + 2] === 0x0a) return i;
  }
  return -1;
}

export function parseSmtp(st) {
  const r = { commands: [], cleartextAuth: [], mails: [], starttls: false, helo: '' };
  const b = maskedDir(st, 0), raw = dirData(st, 0);
  let o = 0;
  while (o < b.length) {
    let e = o; while (e < b.length && b[e] !== 10) e++;
    const text = atext(b, o, e).replace(/\r$/, '');
    const frame = frameAt(st, 0, o);
    const verb = text.split(' ')[0].toUpperCase();
    if (verb === 'EHLO' || verb === 'HELO') r.helo = text.slice(5);
    if (verb === 'AUTH') {
      const mech = (text.split(' ')[1] || '').toUpperCase();
      if (/^(PLAIN|LOGIN|CRAM-MD5|DIGEST-MD5|XOAUTH2|NTLM)$/.test(mech) && !r.starttls) r.cleartextAuth.push({ frame, method: `SMTP AUTH ${mech}` });
      r.commands.push({ frame, text: `AUTH ${mech}` });
      o = e + 1;
      continue;
    }
    if (text !== MASK && text !== '') r.commands.push({ frame, text });
    if (verb === 'STARTTLS') { r.starttls = true; break; }
    if (verb === 'DATA') {
      const s = e + 1;
      const t = findTerminator(raw, s);
      const end = t < 0 ? raw.length : t;
      const data = dotUnstuff(raw.subarray(s, end));
      r.mails.push({ frame: frameAt(st, 0, s), data, ...mailHeaders(data), complete: t >= 0 });
      o = t < 0 ? b.length : t + 3;
      continue;
    }
    o = e + 1;
  }
  return r;
}

export function parsePop3(st) {
  const r = { commands: [], cleartextAuth: [], mails: [], stls: false };
  const cl = lines(maskedDir(st, 0)).filter((l) => l.text !== MASK && l.text !== '');
  const retrs = [];
  for (const l of cl) {
    const frame = frameAt(st, 0, l.offset);
    const verb = l.text.split(' ')[0].toUpperCase();
    if (verb === 'STLS') { r.stls = true; r.commands.push({ frame, text: l.text }); break; }
    if ((verb === 'PASS' || verb === 'APOP') && !r.stls) r.cleartextAuth.push({ frame, method: verb === 'APOP' ? 'POP3 APOP (digest, replayable)' : 'POP3 USER/PASS' });
    if (verb === 'AUTH' && /PLAIN|LOGIN/i.test(l.text)) r.cleartextAuth.push({ frame, method: `POP3 AUTH ${(l.text.split(' ')[1] || '').toUpperCase()}` });
    r.commands.push({ frame, text: SECRET_VERBS.has(verb) ? verbOnly(l.text) : l.text });
    if (verb === 'RETR' || verb === 'TOP') retrs.push(verb);
  }
  if (retrs.length && !r.stls) {
    const b = dirData(st, 1);
    const verbs = cl.map((l) => l.text.split(' ')[0].toUpperCase());
    const hasArg = cl.map((l) => l.text.trim().split(/\s+/).length > 1);
    let o = 0;
    const line = () => { let e = o; while (e < b.length && b[e] !== 10) e++; const t = ascii(b, o, e); o = e + 1; return t; };
    line(); // greeting
    for (let i = 0; i < verbs.length && o < b.length; i++) {
      const v = verbs[i];
      if (v === 'AUTH') break;
      const status = line();
      const multi = status.startsWith('+OK') && (v === 'RETR' || v === 'TOP' || v === 'CAPA' || ((v === 'LIST' || v === 'UIDL') && !hasArg[i]));
      if (!multi) continue;
      const s = o;
      const t = findTerminator(b, s);
      if (t < 0) { if (v === 'RETR' || v === 'TOP') { const data = dotUnstuff(b.subarray(s)); r.mails.push({ frame: frameAt(st, 1, s), data, ...mailHeaders(data), complete: false }); } break; }
      if (v === 'RETR' || v === 'TOP') { const data = dotUnstuff(b.subarray(s, t)); r.mails.push({ frame: frameAt(st, 1, s), data, ...mailHeaders(data), complete: true }); }
      o = t + 3;
    }
  }
  return r;
}

export function parseImap(st) {
  const r = { commands: [], cleartextAuth: [], starttls: false };
  for (const l of lines(maskedDir(st, 0))) {
    if (l.text === MASK || l.text === '' || /^\*\*\*\*( \{\d+\+?\})?$/.test(l.text)) continue;
    const frame = frameAt(st, 0, l.offset);
    const parts = l.text.split(' ');
    const verb = (parts[1] || '').toUpperCase();
    if (verb === 'STARTTLS') { r.starttls = true; r.commands.push({ frame, text: l.text }); break; }
    if (verb === 'LOGIN' && !r.starttls) { r.cleartextAuth.push({ frame, method: 'IMAP LOGIN' }); r.commands.push({ frame, text: `${parts[0]} LOGIN ****` }); continue; }
    if (verb === 'AUTHENTICATE') {
      const mech = (parts[2] || '').toUpperCase();
      if (/^(PLAIN|LOGIN)$/.test(mech) && !r.starttls) r.cleartextAuth.push({ frame, method: `IMAP AUTHENTICATE ${mech}` });
      r.commands.push({ frame, text: `${parts[0]} AUTHENTICATE ${mech}` });
      continue;
    }
    if (/^[A-Za-z0-9+/=]+$/.test(l.text) && r.commands.length && /AUTHENTICATE/.test(r.commands[r.commands.length - 1].text)) continue;
    if (parts.length >= 2 && /^[A-Za-z0-9.]+$/.test(parts[0])) r.commands.push({ frame, text: l.text.length > 200 ? `${l.text.slice(0, 200)} [line ${l.text.length} chars]` : l.text });
  }
  return r;
}

// Telnet: strip IAC negotiation, detect login prompts (fact only).
export function parseTelnet(st) {
  const r = { options: 0, cleartextAuth: [], serverPreview: '' };
  const sb = dirData(st, 1);
  const text = stripIac(sb, r);
  const pw = text.search(/password\s*:/i);
  if (pw >= 0) {
    const cb = dirData(st, 0);
    if (cb.length) {
      // locate the server offset of the prompt to find the frame
      const promptOff = mapStrippedOffset(sb, pw);
      r.cleartextAuth.push({ frame: frameAt(st, 1, promptOff), method: 'Telnet login (password prompt answered in cleartext)' });
    }
  }
  r.loginPrompt = /login\s*:|username\s*:/i.test(text);
  return r;
}
function stripIac(b, r) {
  let out = '';
  for (let i = 0; i < b.length; i++) {
    if (b[i] === 0xff && i + 1 < b.length) {
      const c = b[i + 1];
      if (c === 0xff) { out += '\xff'; i++; continue; }
      if (c >= 251 && c <= 254) { i += 2; r.options++; continue; }
      if (c === 250) { while (i < b.length && !(b[i] === 0xff && b[i + 1] === 240)) i++; i++; continue; }
      i++; continue;
    }
    out += String.fromCharCode(b[i]);
  }
  return out;
}
function mapStrippedOffset(b, idx) {
  let n = 0;
  for (let i = 0; i < b.length; i++) {
    if (b[i] === 0xff && i + 1 < b.length) {
      const c = b[i + 1];
      if (c === 0xff) { if (n === idx) return i; n++; i++; continue; }
      if (c >= 251 && c <= 254) { i += 2; continue; }
      if (c === 250) { while (i < b.length && !(b[i] === 0xff && b[i + 1] === 240)) i++; i++; continue; }
      i++; continue;
    }
    if (n === idx) return i;
    n++;
  }
  return 0;
}

// --- TFTP --------------------------------------------------------------------
export function parseTftpRequest(p) {
  if (p.length < 4) return null;
  const op = u16(p, 0);
  if (op !== 1 && op !== 2) return null;
  const parts = ascii(p, 2, p.length).split('\0');
  if (parts.length < 2 || !/^(netascii|octet|mail)$/i.test(parts[1])) return null;
  const opts = {};
  for (let i = 2; i + 1 < parts.length; i += 2) if (parts[i]) opts[parts[i].toLowerCase()] = parts[i + 1];
  return { op: op === 1 ? 'RRQ' : 'WRQ', file: parts[0], mode: parts[1].toLowerCase(), options: opts };
}
