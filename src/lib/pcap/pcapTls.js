// TLS record/handshake parsing (ClientHello, ServerHello, Certificate),
// JA3/JA3S/JA4/JA4S via the workbench's netparse implementation, X.509
// summaries, and QUIC v1/v2 client Initial decryption for SNI/ALPN/JA4.
import { ja3 as npJa3, ja3s as npJa3s, ja4 as npJa4, ja4s as npJa4s } from '../networking/netparse.js';
import { parseDER, childrenOf, content, decodeName, decodeTime, decodeOID, algName, decodeInteger, raw } from '../binary/derReader.js';
import { bytesToHex, sha256Hex } from '../binary/binUtils.js';
import { sha1 } from '@noble/hashes/legacy.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { extract as hkdfExtract, expand as hkdfExpand } from '@noble/hashes/hkdf.js';
import { gcm, ecb } from '@noble/ciphers/aes.js';
import { u16 } from './pcapDecode.js';

export const TLS_VERSIONS = { 0x0300: 'SSL 3.0', 0x0301: 'TLS 1.0', 0x0302: 'TLS 1.1', 0x0303: 'TLS 1.2', 0x0304: 'TLS 1.3', 0x0002: 'SSL 2.0', 0xfeff: 'DTLS 1.0', 0xfefd: 'DTLS 1.2', 0xfefc: 'DTLS 1.3' };
export const CIPHERS = {
  0x1301: 'TLS_AES_128_GCM_SHA256', 0x1302: 'TLS_AES_256_GCM_SHA384', 0x1303: 'TLS_CHACHA20_POLY1305_SHA256',
  0xc02b: 'TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256', 0xc02f: 'TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256', 0xc02c: 'TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384',
  0xc030: 'TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384', 0xcca9: 'TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256', 0xcca8: 'TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256',
  0xc013: 'TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA', 0xc014: 'TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA', 0xc009: 'TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA', 0xc00a: 'TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA',
  0xc027: 'TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256', 0xc028: 'TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384', 0xc023: 'TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256', 0xc024: 'TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384',
  0x009c: 'TLS_RSA_WITH_AES_128_GCM_SHA256', 0x009d: 'TLS_RSA_WITH_AES_256_GCM_SHA384', 0x002f: 'TLS_RSA_WITH_AES_128_CBC_SHA', 0x0035: 'TLS_RSA_WITH_AES_256_CBC_SHA',
  0x003c: 'TLS_RSA_WITH_AES_128_CBC_SHA256', 0x003d: 'TLS_RSA_WITH_AES_256_CBC_SHA256', 0x000a: 'TLS_RSA_WITH_3DES_EDE_CBC_SHA', 0x0005: 'TLS_RSA_WITH_RC4_128_SHA', 0x0004: 'TLS_RSA_WITH_RC4_128_MD5',
  0x009e: 'TLS_DHE_RSA_WITH_AES_128_GCM_SHA256', 0x009f: 'TLS_DHE_RSA_WITH_AES_256_GCM_SHA384', 0x0033: 'TLS_DHE_RSA_WITH_AES_128_CBC_SHA', 0x0039: 'TLS_DHE_RSA_WITH_AES_256_CBC_SHA',
  0x00ff: 'TLS_EMPTY_RENEGOTIATION_INFO_SCSV', 0x5600: 'TLS_FALLBACK_SCSV',
};
const HS_TYPES = { 0: 'HelloRequest', 1: 'ClientHello', 2: 'ServerHello', 4: 'NewSessionTicket', 8: 'EncryptedExtensions', 11: 'Certificate', 12: 'ServerKeyExchange', 13: 'CertificateRequest', 14: 'ServerHelloDone', 15: 'CertificateVerify', 16: 'ClientKeyExchange', 20: 'Finished' };
export const isGrease = (v) => ((v >> 8) & 0xff) === (v & 0xff) && (v & 0x0f) === 0x0a;

function hexByte(b) { return bytesToHex(b); }
function pick(text, label) {
  const m = text.match(new RegExp(`^${label}\\s*: (\\S+)`, 'm'));
  return m ? m[1] : '';
}

export function looksLikeTls(b) {
  return b && b.length >= 5 && (b[0] === 0x16 || b[0] === 0x15 || b[0] === 0x17 || b[0] === 0x14) && b[1] === 3 && b[2] <= 4;
}

// Walk the records of one direction.  Returns { records, handshakes:[{type,msg,offset}], alerts, appData, ccsAt, warnings }
export function parseTlsRecords(b) {
  const r = { records: 0, handshakes: [], alerts: [], appData: 0, ccs: false, recordVersions: new Set(), warnings: [] };
  let o = 0;
  let hs = [];
  const hsMap = [];
  let hsLen = 0;
  let afterCcs = false;
  while (o + 5 <= b.length) {
    const type = b[o], ver = u16(b, o + 1), len = u16(b, o + 3);
    if (type < 20 || type > 24 || b[o + 1] !== 3) { if (r.records === 0) return null; r.warnings.push(`non-TLS bytes at offset ${o}`); break; }
    r.records++;
    r.recordVersions.add(ver);
    const end = Math.min(b.length, o + 5 + len);
    if (o + 5 + len > b.length) r.warnings.push(`TLS record at offset ${o} truncated (${len} declared, ${b.length - o - 5} present)`);
    const body = b.subarray(o + 5, end);
    if (type === 22 && !afterCcs) {
      hsMap.push({ bufStart: hsLen, dirOff: o + 5 });
      hs.push(body); hsLen += body.length;
    } else if (type === 21) {
      if (body.length === 2 && !afterCcs) r.alerts.push({ level: body[0], desc: body[1], offset: o });
      else r.alerts.push({ encrypted: true, offset: o });
    } else if (type === 20) { r.ccs = true; afterCcs = true; }
    else if (type === 23) r.appData += body.length;
    o += 5 + len;
  }
  // split handshake messages
  if (hsLen) {
    const buf = new Uint8Array(hsLen);
    let q = 0; for (const x of hs) { buf.set(x, q); q += x.length; }
    let p = 0;
    while (p + 4 <= buf.length) {
      const t = buf[p], l = (buf[p + 1] << 16) | (buf[p + 2] << 8) | buf[p + 3];
      if (!HS_TYPES[t] && t !== 3 && t !== 24 && t !== 25) break;
      if (p + 4 + l > buf.length) { r.warnings.push(`${HS_TYPES[t] || 'handshake'} message truncated`); r.handshakes.push({ type: t, msg: buf.subarray(p), truncated: true }); break; }
      const endPos = p + 3 + l;
      let mp = hsMap[0];
      for (const x of hsMap) if (x.bufStart <= endPos) mp = x;
      r.handshakes.push({ type: t, msg: buf.subarray(p, p + 4 + l), endOffset: mp ? mp.dirOff + (endPos - mp.bufStart) : 0 });
      p += 4 + l;
    }
  }
  return r;
}

// Parse a ClientHello or ServerHello handshake message (with 4-byte header).
export function parseHello(msg) {
  const t = msg[0];
  const b = msg.subarray(4);
  let o = 0;
  const need = (n) => { if (o + n > b.length) throw new Error('truncated hello'); };
  need(2 + 32 + 1);
  const h = { type: t === 1 ? 'client' : 'server', legacyVersion: u16(b, 0) };
  o = 34;
  const sl = b[o]; o += 1; need(sl); o += sl;
  if (t === 1) {
    need(2); const cl = u16(b, o); o += 2; need(cl);
    h.ciphers = []; for (let i = 0; i < cl; i += 2) h.ciphers.push(u16(b, o + i)); o += cl;
    need(1); const ml = b[o]; o += 1 + ml;
  } else {
    need(3); h.cipher = u16(b, o); o += 2; h.compression = b[o]; o += 1;
  }
  h.extensions = [];
  if (o + 2 <= b.length) {
    const el = u16(b, o); o += 2;
    const end = Math.min(b.length, o + el);
    while (o + 4 <= end) {
      const et = u16(b, o), l = u16(b, o + 2);
      const data = b.subarray(o + 4, Math.min(end, o + 4 + l));
      h.extensions.push(et);
      if (et === 0 && t === 1 && data.length >= 5) {
        const nl = u16(data, 3); let s = ''; for (let i = 0; i < nl && 5 + i < data.length; i++) s += String.fromCharCode(data[5 + i]);
        h.sni = s;
      } else if (et === 16 && data.length >= 2) {
        const list = []; let p = 2;
        while (p < data.length) { const n = data[p]; let s = ''; for (let i = 0; i < n && p + 1 + i < data.length; i++) s += String.fromCharCode(data[p + 1 + i]); list.push(s); p += 1 + n; }
        h.alpn = list;
      } else if (et === 43) {
        if (t === 1 && data.length >= 1) { h.supportedVersions = []; for (let p = 1; p + 1 < data.length && p <= data[0]; p += 2) h.supportedVersions.push(u16(data, p)); }
        else if (data.length >= 2) h.selectedVersion = u16(data, 0);
      } else if (et === 10 && data.length >= 2) {
        h.groups = []; for (let p = 2; p + 1 < data.length; p += 2) h.groups.push(u16(data, p));
      }
      o += 4 + l;
    }
  }
  h.version = h.selectedVersion || (h.supportedVersions ? Math.max(...h.supportedVersions.filter((v) => !isGrease(v)), 0) || h.legacyVersion : h.legacyVersion);
  return h;
}

export function fingerprints(msg, quic = false) {
  const hex = hexByte(msg);
  const out = {};
  try {
    if (msg[0] === 1) {
      const a = npJa3(hex); out.ja3 = pick(a, 'JA3 MD5'); out.ja3Full = pick(a, 'JA3');
      const b = npJa4(hex); out.ja4 = pick(b, 'JA4');
      if (quic && out.ja4) out.ja4 = 'q' + out.ja4.slice(1);
    } else {
      const a = npJa3s(hex); out.ja3s = pick(a, 'JA3S MD5'); out.ja3sFull = pick(a, 'JA3S');
      const b = npJa4s(hex); out.ja4s = pick(b, 'JA4S');
      if (quic && out.ja4s) out.ja4s = 'q' + out.ja4s.slice(1);
    }
  } catch (e) { out.error = e.message; }
  return out;
}

// Certificate handshake (TLS <= 1.2 layout) -> list of DER blobs
export function certificateList(msg) {
  const b = msg.subarray(4);
  const out = [];
  if (b.length < 3) return out;
  const total = (b[0] << 16) | (b[1] << 8) | b[2];
  let o = 3;
  const end = Math.min(b.length, 3 + total);
  while (o + 3 <= end) {
    const l = (b[o] << 16) | (b[o + 1] << 8) | b[o + 2];
    if (o + 3 + l > end) break;
    out.push(b.subarray(o + 3, o + 3 + l));
    o += 3 + l;
  }
  return out;
}

export function summariseCert(der) {
  const c = { size: der.length, sha1: bytesToHex(sha1(der)), sha256: sha256Hex(der) };
  try {
    const { root } = parseDER(der);
    const top = childrenOf(root);
    const tbs = childrenOf(top[0]);
    let i = 0;
    if (tbs[0] && tbs[0].cls === 2 && tbs[0].num === 0) { const v = childrenOf(tbs[0])[0]; c.version = v ? (decodeInteger(content(der, v)).value || 0) + 1 : 1; i = 1; } else c.version = 1;
    c.serial = decodeInteger(content(der, tbs[i])).hex; i++;
    c.signatureAlgorithm = algName(tbs[i], der).name; i++;
    c.issuer = decodeName(tbs[i], der).text; i++;
    const val = childrenOf(tbs[i]); i++;
    const nb = decodeTime(val[0], der), na = decodeTime(val[1], der);
    c.notBefore = nb.iso; c.notAfter = na.iso;
    c.notBeforeMs = nb.date ? nb.date.getTime() : null; c.notAfterMs = na.date ? na.date.getTime() : null;
    c.subject = decodeName(tbs[i], der).text; i++;
    const spki = childrenOf(tbs[i]); i++;
    c.keyAlgorithm = algName(spki[0], der).name;
    if (/rsa/i.test(c.keyAlgorithm) && spki[1]) {
      try {
        const bits = content(der, spki[1]).subarray(1);
        const inner = parseDER(bits).root;
        const mod = content(bits, childrenOf(inner)[0]);
        let n = mod.length; let k = 0; while (k < mod.length && mod[k] === 0) { k++; n--; }
        c.keyBits = n * 8 - (mod[k] ? Math.clz32(mod[k]) - 24 : 0);
      } catch { /* ignore */ }
    }
    c.san = [];
    for (; i < tbs.length; i++) {
      if (tbs[i].cls === 2 && tbs[i].num === 3) {
        for (const ext of childrenOf(childrenOf(tbs[i])[0])) {
          const kids = childrenOf(ext);
          const oid = decodeOID(content(der, kids[0]));
          const val2 = kids[kids.length - 1];
          if (oid === '2.5.29.17') {
            const inner = content(der, val2);
            const seq = parseDER(inner).root;
            for (const gn of childrenOf(seq)) {
              if (gn.cls === 2 && gn.num === 2) { let s = ''; const cc = content(inner, gn); for (const x of cc) s += String.fromCharCode(x); c.san.push(s); }
              else if (gn.cls === 2 && gn.num === 7) { const cc = content(inner, gn); c.san.push(cc.length === 4 ? [...cc].join('.') : bytesToHex(cc)); }
            }
          } else if (oid === '2.5.29.19') {
            const inner = content(der, val2);
            const seq = parseDER(inner).root;
            const k2 = childrenOf(seq);
            c.ca = !!(k2[0] && k2[0].num === 1 && content(inner, k2[0])[0]);
          }
        }
      }
    }
    c.selfSigned = c.subject === c.issuer;
    const cn = c.subject.match(/(?:^|, )CN=([^,]+)/);
    c.commonName = cn ? cn[1] : '';
  } catch (e) { c.error = `certificate parse failed: ${e.message}`; }
  void raw;
  return c;
}

// --- QUIC ------------------------------------------------------------------
const QUIC_V1 = 0x00000001, QUIC_V2 = 0x6b3343cf;
const SALT_V1 = hexToU8('38762cf7f55934b34d179ae6a4c80cadccbb7f0a');
const SALT_V2 = hexToU8('0dede3def700a6db819381be6e269dcbf9bd2ed9');
function hexToU8(h) { const o = new Uint8Array(h.length / 2); for (let i = 0; i < o.length; i++) o[i] = parseInt(h.substr(i * 2, 2), 16); return o; }

function expandLabel(secret, label, len) {
  const full = new TextEncoder().encode('tls13 ' + label);
  const info = new Uint8Array(2 + 1 + full.length + 1);
  info[0] = len >> 8; info[1] = len & 0xff; info[2] = full.length; info.set(full, 3); info[3 + full.length] = 0;
  return hkdfExpand(sha256, secret, info, len);
}

const keyCache = new Map();
function initialKeys(dcid, version) {
  const k = `${version}|${bytesToHex(dcid)}`;
  if (keyCache.has(k)) return keyCache.get(k);
  const v2 = version === QUIC_V2;
  const init = hkdfExtract(sha256, dcid, v2 ? SALT_V2 : SALT_V1);
  const cs = expandLabel(init, 'client in', 32);
  const keys = {
    key: expandLabel(cs, v2 ? 'quicv2 key' : 'quic key', 16),
    iv: expandLabel(cs, v2 ? 'quicv2 iv' : 'quic iv', 12),
    hp: expandLabel(cs, v2 ? 'quicv2 hp' : 'quic hp', 16),
  };
  if (keyCache.size > 1000) keyCache.clear();
  keyCache.set(k, keys);
  return keys;
}

function varint(b, o) {
  if (o >= b.length) return null;
  const pre = b[o] >> 6, len = 1 << pre;
  if (o + len > b.length) return null;
  let v = b[o] & 0x3f;
  for (let i = 1; i < len; i++) v = v * 256 + b[o + i];
  return { v, n: len };
}

export function isQuicLongHeader(p) {
  if (p.length < 7 || !(p[0] & 0x80) || !(p[0] & 0x40)) return false;
  const v = ((p[1] << 24) | (p[2] << 16) | (p[3] << 8) | p[4]) >>> 0;
  return v === QUIC_V1 || v === QUIC_V2 || v === 0 || (v & 0xffffff00) === 0xff000000;
}

// Decrypt client Initial packets in one UDP datagram.  keyDcid: original DCID if known.
// Returns { packets: [{version, dcid, scid, crypto:[{offset,data}], error}] }
export function parseQuicDatagram(p, keyDcid) {
  const out = [];
  let o = 0;
  for (let guard = 0; guard < 8 && o + 7 <= p.length; guard++) {
    const b0 = p[o];
    if (!(b0 & 0x80)) break;
    const version = ((p[o + 1] << 24) | (p[o + 2] << 16) | (p[o + 3] << 8) | p[o + 4]) >>> 0;
    let q = o + 5;
    const dl = p[q]; q++;
    if (dl > 20 || q + dl > p.length) break;
    const dcid = p.subarray(q, q + dl); q += dl;
    const sl = p[q]; q++;
    if (sl > 20 || q + sl > p.length) break;
    const scid = p.subarray(q, q + sl); q += sl;
    const pk = { version, dcid: bytesToHex(dcid), scid: bytesToHex(scid) };
    if (version === 0) { pk.type = 'Version Negotiation'; out.push(pk); break; }
    if (version !== QUIC_V1 && version !== QUIC_V2) { pk.type = 'unknown version'; out.push(pk); break; }
    const ptype = (b0 >> 4) & 3;
    const isInitial = version === QUIC_V1 ? ptype === 0 : ptype === 1;
    const isRetry = version === QUIC_V1 ? ptype === 3 : ptype === 0;
    pk.type = isInitial ? 'Initial' : isRetry ? 'Retry' : (version === QUIC_V1 ? ['Initial', '0-RTT', 'Handshake', 'Retry'] : ['Retry', 'Initial', '0-RTT', 'Handshake'])[ptype];
    if (isRetry) { out.push(pk); break; }
    if (isInitial) {
      const tl = varint(p, q); if (!tl) break;
      q += tl.n + tl.v;
    }
    const ln = varint(p, q); if (!ln) break;
    q += ln.n;
    const pnOff = q;
    const pktEnd = Math.min(p.length, pnOff + ln.v);
    if (isInitial) {
      const tryKeys = [];
      if (keyDcid) tryKeys.push(keyDcid);
      tryKeys.push(dcid);
      let ok = false;
      for (const kd of tryKeys) {
        const res = decryptInitial(p, o, pnOff, pktEnd, kd, version);
        if (res) { pk.crypto = res.crypto; pk.frames = res.frames; pk.keyDcid = kd; ok = true; break; }
      }
      if (!ok) pk.error = 'Initial packet could not be decrypted (server Initial or keys from an unseen DCID)';
    }
    out.push(pk);
    o = pktEnd;
  }
  return out;
}

function decryptInitial(p, start, pnOff, end, dcid, version) {
  if (pnOff + 4 + 16 > end) return null;
  const k = initialKeys(dcid, version);
  const sample = p.subarray(pnOff + 4, pnOff + 20);
  const mask = ecb(k.hp, { disablePadding: true }).encrypt(sample);
  const b0 = p[start] ^ (mask[0] & 0x0f);
  const pnLen = (b0 & 3) + 1;
  const header = p.slice(start, pnOff + pnLen);
  header[0] = b0;
  let pn = 0;
  for (let i = 0; i < pnLen; i++) { header[pnOff - start + i] ^= mask[1 + i]; pn = pn * 256 + header[pnOff - start + i]; }
  const nonce = k.iv.slice();
  for (let i = 0; i < 8; i++) nonce[11 - i] ^= Math.floor(pn / Math.pow(256, i)) & 0xff;
  let plain;
  try { plain = gcm(k.key, nonce, header).decrypt(p.subarray(pnOff + pnLen, end)); } catch { return null; }
  const crypto = [];
  const frames = {};
  let o = 0;
  while (o < plain.length) {
    const t = plain[o];
    if (t === 0) { o++; frames.PADDING = (frames.PADDING || 0) + 1; continue; }
    if (t === 1) { o++; frames.PING = (frames.PING || 0) + 1; continue; }
    if (t === 2 || t === 3) {
      o++;
      const la = varint(plain, o); if (!la) break; o += la.n;
      const dl = varint(plain, o); if (!dl) break; o += dl.n;
      const rc = varint(plain, o); if (!rc) break; o += rc.n;
      const fr = varint(plain, o); if (!fr) break; o += fr.n;
      for (let i = 0; i < rc.v * 2; i++) { const x = varint(plain, o); if (!x) break; o += x.n; }
      if (t === 3) for (let i = 0; i < 3; i++) { const x = varint(plain, o); if (!x) break; o += x.n; }
      frames.ACK = (frames.ACK || 0) + 1;
      continue;
    }
    if (t === 6) {
      o++;
      const off = varint(plain, o); if (!off) break; o += off.n;
      const len = varint(plain, o); if (!len) break; o += len.n;
      crypto.push({ offset: off.v, data: plain.slice(o, o + len.v) });
      o += len.v;
      frames.CRYPTO = (frames.CRYPTO || 0) + 1;
      continue;
    }
    if (t === 0x1c || t === 0x1d) { frames.CONNECTION_CLOSE = 1; break; }
    frames[`type 0x${t.toString(16)}`] = 1;
    break;
  }
  return { crypto, frames };
}

// Assemble CRYPTO frames; returns the first complete handshake message or null.
export function assembleCrypto(frames) {
  const sorted = frames.slice().sort((a, b) => a.offset - b.offset);
  let next = 0;
  const parts = [];
  for (const f of sorted) {
    if (f.offset > next) break;
    const s = next - f.offset;
    if (s < f.data.length) { parts.push(f.data.subarray(s)); next += f.data.length - s; }
  }
  const total = parts.reduce((n, x) => n + x.length, 0);
  const buf = new Uint8Array(total);
  let q = 0; for (const x of parts) { buf.set(x, q); q += x.length; }
  if (buf.length < 4) return null;
  const l = (buf[1] << 16) | (buf[2] << 8) | buf[3];
  if (buf.length < 4 + l) return null;
  return buf.subarray(0, 4 + l);
}
