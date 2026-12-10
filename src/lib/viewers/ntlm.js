/**
 * NTLM (Type 1 / 2 / 3) and SPNEGO / GSSAPI wrapper viewers.
 *
 * Decode viewers only: they parse captured NTLMSSP messages and emit the
 * hashcat / John NetNTLMv1 and NetNTLMv2 strings a blue team uses to gauge
 * exposure to offline cracking. Nothing here forges or sends anything.
 *
 * VIEWERS: ntlm, spnego
 * OPS:     ntlm_message_view (viewersNtlmType2), spnego_token_view
 *
 * Overlap with the catalogue: ntlm (NT hash), ntlmv1 / ntlmv2 (response
 * generators) live in src/lib/hashes.js and are generators, not decoders - no
 * overlap. This module never generates a response, only reads one back.
 */

import { node, rng, result, sum, finding, viewerOp } from './tree.js';
import { toHex, isoFromFiletime } from './common.js';
import { parseDER, childrenOf, content, decodeOID, oidName } from '../binary/derReader.js';

const SIG = [0x4e, 0x54, 0x4c, 0x4d, 0x53, 0x53, 0x50, 0x00]; // "NTLMSSP\0"

// NTLMSSP_NEGOTIATE_* flags (MS-NLMP 2.2.2.5), bit -> name.
const FLAGS = [
  [0x00000001, 'NEGOTIATE_UNICODE'],
  [0x00000002, 'NEGOTIATE_OEM'],
  [0x00000004, 'REQUEST_TARGET'],
  [0x00000010, 'NEGOTIATE_SIGN'],
  [0x00000020, 'NEGOTIATE_SEAL'],
  [0x00000040, 'NEGOTIATE_DATAGRAM'],
  [0x00000080, 'NEGOTIATE_LM_KEY'],
  [0x00000200, 'NEGOTIATE_NTLM'],
  [0x00000800, 'NEGOTIATE_ANONYMOUS'],
  [0x00001000, 'NEGOTIATE_OEM_DOMAIN_SUPPLIED'],
  [0x00002000, 'NEGOTIATE_OEM_WORKSTATION_SUPPLIED'],
  [0x00008000, 'NEGOTIATE_ALWAYS_SIGN'],
  [0x00010000, 'TARGET_TYPE_DOMAIN'],
  [0x00020000, 'TARGET_TYPE_SERVER'],
  [0x00080000, 'NEGOTIATE_EXTENDED_SESSIONSECURITY'],
  [0x00100000, 'NEGOTIATE_IDENTIFY'],
  [0x00400000, 'REQUEST_NON_NT_SESSION_KEY'],
  [0x00800000, 'NEGOTIATE_TARGET_INFO'],
  [0x02000000, 'NEGOTIATE_VERSION'],
  [0x20000000, 'NEGOTIATE_128'],
  [0x40000000, 'NEGOTIATE_KEY_EXCH'],
  [0x80000000, 'NEGOTIATE_56'],
];

const AV_IDS = {
  0x0000: 'MsvAvEOL',
  0x0001: 'MsvAvNbComputerName',
  0x0002: 'MsvAvNbDomainName',
  0x0003: 'MsvAvDnsComputerName',
  0x0004: 'MsvAvDnsDomainName',
  0x0005: 'MsvAvDnsTreeName',
  0x0006: 'MsvAvFlags',
  0x0007: 'MsvAvTimestamp',
  0x0008: 'MsvAvSingleHost',
  0x0009: 'MsvAvTargetName',
  0x000a: 'MsvAvChannelBindings',
};
const AV_FLAGS = [[0x1, 'account authenticated with a constrained session'], [0x2, 'MIC present'], [0x4, 'SPN from untrusted source']];

function u16(b, o) { return b[o] | (b[o + 1] << 8); }
function u32(b, o) { return (b[o] | (b[o + 1] << 8) | (b[o + 2] << 16) | (b[o + 3] << 24)) >>> 0; }
function u64(b, o) { let v = 0n; for (let i = 7; i >= 0; i--) v = (v << 8n) | BigInt(b[o + i] || 0); return v; }

function utf16le(b, o, len) {
  let s = '';
  for (let i = 0; i + 1 < len; i += 2) s += String.fromCharCode(b[o + i] | (b[o + i + 1] << 8));
  return s;
}
function oem(b, o, len) { let s = ''; for (let i = 0; i < len; i++) s += String.fromCharCode(b[o + i]); return s; }

function decodeFlags(v) {
  const on = [];
  for (const [bit, name] of FLAGS) if (v & bit) on.push(name);
  return on;
}

function secBuf(b, o) {
  // Security buffer: len(2), maxlen(2), offset(4)
  return { len: u16(b, o), max: u16(b, o + 2), off: u32(b, o + 4) };
}

function fieldStr(res, b, name, o, unicode) {
  const sb = secBuf(b, o);
  if (sb.len === 0) return { node: null, value: '' };
  if (sb.off + sb.len > b.length) { res.warnings.push(name + ' security buffer points past the message (offset ' + sb.off + ', len ' + sb.len + ').'); return { node: node(name, 'string', '(truncated)', { flag: 'medium' }), value: '' }; }
  const value = unicode ? utf16le(b, sb.off, sb.len) : oem(b, sb.off, sb.len);
  return { node: node(name, 'string', value, { raw: rng(sb.off, sb.len), note: unicode ? 'UTF-16LE' : 'OEM' }), value, sb };
}

function versionNode(b, o) {
  if (o + 8 > b.length) return null;
  const major = b[o], minor = b[o + 1], build = u16(b, o + 2), ntlmRev = b[o + 7];
  return node('version', 'os version', major + '.' + minor + '.' + build, { raw: rng(o, 8), note: 'NTLMSSP revision ' + ntlmRev });
}

function avPairsNode(res, b, off, len, label) {
  const kids = [];
  const parsed = {};
  let p = off;
  const end = off + len;
  while (p + 4 <= end) {
    const id = u16(b, p), l = u16(b, p + 2);
    const name = AV_IDS[id] || ('AvId 0x' + id.toString(16));
    const vo = p + 4;
    if (vo + l > end) { res.warnings.push('AV pair ' + name + ' length ' + l + ' overruns target info.'); break; }
    let val = '';
    let note;
    if (id === 0x0000) { kids.push(node(name, 'av', 'end of list', { raw: rng(p, 4) })); p = vo + l; break; }
    if ([0x0001, 0x0002, 0x0003, 0x0004, 0x0005, 0x0009].includes(id)) { val = utf16le(b, vo, l); }
    else if (id === 0x0006) { const f = u32(b, vo); val = '0x' + f.toString(16); note = AV_FLAGS.filter(([bit]) => f & bit).map(([, n]) => n).join(', '); }
    else if (id === 0x0007) { const ft = u64(b, vo); val = isoFromFiletime(ft) || ('FILETIME ' + ft); note = 'MsvAvTimestamp'; }
    else if (id === 0x000a) { val = toHex(b.subarray(vo, vo + l)); note = 'MD5 channel bindings hash'; }
    else val = toHex(b.subarray(vo, vo + l));
    parsed[name] = val;
    kids.push(node(name, 'av', val, { raw: rng(p, 4 + l), note }));
    p = vo + l;
  }
  return { node: node(label, 'target info', undefined, { raw: rng(off, len), children: kids, note: kids.length + ' AV pairs' }), parsed };
}

function detectMsg(b) {
  if (b.length < 12) return 0;
  for (let i = 0; i < 8; i++) if (b[i] !== SIG[i]) return 0;
  return u32(b, 8);
}

/** Descriptive protocol-weakness findings from negotiate flags (no secrets involved). */
function flagFindings(res, flags, msg) {
  if (!(flags & 0x00000010) && !(flags & 0x00008000)) finding(res, 'low', 'Signing not negotiated', msg + ' flags have neither NEGOTIATE_SIGN nor ALWAYS_SIGN; the session can be relayed or tampered with.', 'negotiate flags');
  if (!(flags & 0x00000020)) finding(res, 'info', 'Sealing not negotiated', msg + ' flags lack NEGOTIATE_SEAL (no message confidentiality).', 'negotiate flags');
  if (flags & 0x00000080) finding(res, 'low', 'LM session key negotiated', 'NEGOTIATE_LM_KEY uses the weak LM-derived key.', 'negotiate flags');
  if (!(flags & 0x20000000) && !(flags & 0x80000000)) finding(res, 'info', 'No 128-bit or 56-bit key strength flags', 'Weak (40-bit) session keys may be used.', 'negotiate flags');
}

function parseType1(res, b) {
  res.format = 'NTLM Type 1 (NEGOTIATE)';
  const kids = [node('signature', 'magic', 'NTLMSSP', { raw: rng(0, 8) }), node('message type', 'integer', '1', { raw: rng(8, 4), note: 'NEGOTIATE_MESSAGE' })];
  const flags = u32(b, 12);
  const on = decodeFlags(flags);
  kids.push(node('negotiate flags', 'flags', '0x' + flags.toString(16).padStart(8, '0'), { raw: rng(12, 4), children: on.map((n) => node(n, 'flag', 'set')) }));
  const unicode = !!(flags & 0x1);
  if (b.length >= 24) { const d = fieldStr(res, b, 'domain', 16, false); if (d.node) kids.push(d.node); const w = fieldStr(res, b, 'workstation', 24, false); if (w.node) kids.push(w.node); }
  if ((flags & 0x02000000) && b.length >= 40) { const v = versionNode(b, 32); if (v) kids.push(v); }
  res.tree.children = kids;
  sum(res, 'Message', 'Type 1 NEGOTIATE');
  sum(res, 'Flags', on.length + ' set');
  sum(res, 'Unicode', unicode ? 'yes' : 'no (OEM)');
  flagFindings(res, flags, 'NEGOTIATE');
  res.ok = true;
}

function parseType2(res, b) {
  res.format = 'NTLM Type 2 (CHALLENGE)';
  const kids = [node('signature', 'magic', 'NTLMSSP', { raw: rng(0, 8) }), node('message type', 'integer', '2', { raw: rng(8, 4), note: 'CHALLENGE_MESSAGE' })];
  const flags = u32(b, 20);
  const unicode = !!(flags & 0x1);
  const tn = fieldStr(res, b, 'target name', 12, unicode);
  if (tn.node) kids.push(tn.node);
  const on = decodeFlags(flags);
  kids.push(node('negotiate flags', 'flags', '0x' + flags.toString(16).padStart(8, '0'), { raw: rng(20, 4), children: on.map((n) => node(n, 'flag', 'set')) }));
  const challenge = toHex(b.subarray(24, 32));
  kids.push(node('server challenge', 'bytes', challenge, { raw: rng(24, 8), note: '8-byte nonce' }));
  kids.push(node('reserved', 'bytes', toHex(b.subarray(32, 40)), { raw: rng(32, 8) }));
  let tiParsed = {};
  if (flags & 0x00800000) {
    const ti = secBuf(b, 40);
    if (ti.len && ti.off + ti.len <= b.length) { const av = avPairsNode(res, b, ti.off, ti.len, 'target info'); kids.push(av.node); tiParsed = av.parsed; }
  }
  if ((flags & 0x02000000) && b.length >= 56) { const v = versionNode(b, 48); if (v) kids.push(v); }
  res.tree.children = kids;
  sum(res, 'Message', 'Type 2 CHALLENGE');
  sum(res, 'Server challenge', challenge);
  if (tn.value) sum(res, 'Target name', tn.value);
  if (tiParsed.MsvAvDnsComputerName) sum(res, 'DNS computer', tiParsed.MsvAvDnsComputerName);
  if (tiParsed.MsvAvTimestamp) sum(res, 'Timestamp', tiParsed.MsvAvTimestamp);
  if (!(flags & 0x00080000)) finding(res, 'low', 'Extended session security not negotiated', 'Challenge offers NTLMv1-style session security; downgrade exposure.');
  flagFindings(res, flags, 'CHALLENGE');
  res.ok = true;
  res._challenge = challenge;
}

function parseType3(res, b, type2Challenge) {
  res.format = 'NTLM Type 3 (AUTHENTICATE)';
  const kids = [node('signature', 'magic', 'NTLMSSP', { raw: rng(0, 8) }), node('message type', 'integer', '3', { raw: rng(8, 4), note: 'AUTHENTICATE_MESSAGE' })];
  const lm = secBuf(b, 12);
  const nt = secBuf(b, 20);
  const flagsOff = 60;
  const flags = b.length >= 64 ? u32(b, flagsOff) : 0x1;
  const unicode = !!(flags & 0x1) || true; // Type 3 strings are UTF-16LE when UNICODE negotiated; default to unicode
  const dom = fieldStr(res, b, 'domain', 28, unicode);
  const user = fieldStr(res, b, 'user', 36, unicode);
  const host = fieldStr(res, b, 'workstation', 44, unicode);
  const sk = secBuf(b, 52);
  if (dom.node) kids.push(dom.node);
  if (user.node) kids.push(user.node);
  if (host.node) kids.push(host.node);

  const lmResp = lm.off + lm.len <= b.length ? b.subarray(lm.off, lm.off + lm.len) : new Uint8Array(0);
  const ntResp = nt.off + nt.len <= b.length ? b.subarray(nt.off, nt.off + nt.len) : new Uint8Array(0);
  const isV2 = ntResp.length > 24;
  kids.push(node('LM response', 'bytes', lmResp.length ? toHex(lmResp) : '(empty)', { raw: lm.len ? rng(lm.off, lm.len) : undefined, note: lmResp.length + ' bytes' }));

  const ntNode = node('NT response', 'bytes', ntResp.length ? toHex(ntResp.subarray(0, Math.min(24, ntResp.length))) + (ntResp.length > 24 ? '...' : '') : '(empty)', { raw: nt.len ? rng(nt.off, nt.len) : undefined, note: ntResp.length + ' bytes (' + (isV2 ? 'NTLMv2' : 'NTLMv1') + ')' });
  if (isV2 && ntResp.length >= 44) {
    // NTLMv2: NTProofStr(16) then blob (respType, hiRespType, reserved, timestamp, clientChallenge, reserved, AV pairs)
    const proof = ntResp.subarray(0, 16);
    const blobOff = nt.off + 16;
    const ts = u64(ntResp, 24);
    const clientCh = toHex(ntResp.subarray(32, 40));
    const vkids = [
      node('NTProofStr', 'bytes', toHex(proof), { raw: rng(nt.off, 16), note: 'HMAC-MD5 proof' }),
      node('response type', 'integer', String(ntResp[16]), { raw: rng(nt.off + 16, 1) }),
      node('timestamp', 'time', isoFromFiletime(ts) || String(ts), { raw: rng(nt.off + 24, 8), note: 'FILETIME' }),
      node('client challenge', 'bytes', clientCh, { raw: rng(nt.off + 32, 8) }),
    ];
    // AV pairs start at blob offset 28
    const avOff = nt.off + 16 + 28;
    const avLen = nt.len - 16 - 28;
    if (avLen > 0 && avOff + avLen <= b.length) { const av = avPairsNode(res, b, avOff, avLen, 'client target info'); vkids.push(av.node); }
    ntNode.children = vkids;
  }
  kids.push(ntNode);

  if (sk.len && (flags & 0x40000000)) kids.push(node('session key', 'bytes', toHex(b.subarray(sk.off, Math.min(sk.off + sk.len, b.length))), { raw: rng(sk.off, sk.len), note: 'encrypted (KEY_EXCH)' }));
  if (b.length >= 64) { const on = decodeFlags(flags); kids.push(node('negotiate flags', 'flags', '0x' + flags.toString(16).padStart(8, '0'), { raw: rng(flagsOff, 4), children: on.map((n) => node(n, 'flag', 'set')) })); }
  if ((flags & 0x02000000) && b.length >= 72) { const v = versionNode(b, 64); if (v) kids.push(v); }
  // MIC is 16 bytes at offset 72 when version+MIC present (payload offset check)
  const minPayload = Math.min(lm.off, nt.off, dom.sb ? dom.sb.off : 1e9, user.sb ? user.sb.off : 1e9, host.sb ? host.sb.off : 1e9, sk.len ? sk.off : 1e9);
  if (minPayload >= 88 && b.length >= 88) kids.push(node('MIC', 'bytes', toHex(b.subarray(72, 88)), { raw: rng(72, 16), note: 'HMAC-MD5 message integrity code' }));

  res.tree.children = kids;
  sum(res, 'Message', 'Type 3 AUTHENTICATE');
  sum(res, 'User', (dom.value ? dom.value + '\\' : '') + user.value);
  if (host.value) sum(res, 'Workstation', host.value);
  sum(res, 'NT response', isV2 ? 'NTLMv2 (' + ntResp.length + ' bytes)' : 'NTLMv1 (' + ntResp.length + ' bytes)');

  // protocol weaknesses (descriptive)
  if (ntResp.length === 24) finding(res, 'high', 'NTLMv1 response', 'NTLMv1 is weak and deprecated (DES-based); the client should be restricted to NTLMv2 (LmCompatibilityLevel 5).', 'NT response');
  const lmZero = !lmResp.length || lmResp.every((x) => x === 0);
  if (!lmZero && !isV2 && !(lmResp.length === ntResp.length && lmResp.every((x, i) => x === ntResp[i]))) finding(res, 'high', 'LM response present', 'An LM response derived from the LM hash is sent; LM is trivially weak.', 'LM response');
  else if (!lmZero && isV2) finding(res, 'info', 'LMv2 response present', 'LMv2 accompanies the NTLMv2 response.', 'LM response');
  if (b.length >= 64) flagFindings(res, flags, 'AUTHENTICATE');

  // Crackable hash string, if we have the server challenge.
  const chal = (type2Challenge || '').replace(/[^0-9a-fA-F]/g, '').toLowerCase();
  if (chal.length === 16 && ntResp.length) {
    if (isV2) {
      const proofHex = toHex(ntResp.subarray(0, 16));
      const blobHex = toHex(ntResp.subarray(16));
      const h = user.value + '::' + (dom.value || '') + ':' + chal + ':' + proofHex + ':' + blobHex;
      res.tree.children.push(node('NetNTLMv2 hash', 'crack string', h, { note: 'hashcat -m 5600 / John netntlmv2' }));
      sum(res, 'Crack string', 'NetNTLMv2 available (hashcat -m 5600)');
      finding(res, 'info', 'NetNTLMv2 response captured', 'Offline-crackable if the account password is weak.');
    } else if (ntResp.length === 24) {
      const h = user.value + '::' + (dom.value || '') + ':' + toHex(lmResp) + ':' + toHex(ntResp) + ':' + chal;
      res.tree.children.push(node('NetNTLMv1 hash', 'crack string', h, { note: 'hashcat -m 5500 / John netntlm' }));
      sum(res, 'Crack string', 'NetNTLMv1 available (hashcat -m 5500)');
      finding(res, 'medium', 'NetNTLMv1 response captured', 'NTLMv1 is crackable to the NT hash (DES); treat as full compromise of the account.');
    }
  } else if (ntResp.length && !chal) {
    res.warnings.push('Supply the Type 2 server challenge to emit the crackable NetNTLM hash string.');
  }
  res.ok = true;
}

export function parseNtlm(bytes, opts = {}) {
  const res = result('NTLM message');
  const b = bytes;
  const hasSig = b.length >= 8 && SIG.every((v, i) => b[i] === v);
  if (hasSig && b.length < 12) { res.warnings.push('Truncated NTLMSSP message: signature present but the message is only ' + b.length + ' bytes (no complete type field).'); return res; }
  const type = detectMsg(b);
  if (!type) { res.warnings.push('Not an NTLMSSP message: missing "NTLMSSP\\0" signature.'); return res; }
  try {
    if (type === 1) parseType1(res, b);
    else if (type === 2) parseType2(res, b);
    else if (type === 3) parseType3(res, b, opts.type2 || opts.challenge);
    else { res.warnings.push('Unknown NTLM message type ' + type + '.'); }
  } catch (e) {
    res.warnings.push('Partial parse: ' + (e && e.message ? e.message : e));
  }
  return res;
}

const ntlmViewer = {
  id: 'ntlm',
  label: 'NTLM message',
  group: 'Network auth',
  detect(bytes, text) {
    if (bytes && detectMsg(bytes)) return 0.97;
    if (text) { const m = /^(?:NTLM|Negotiate)\s+([A-Za-z0-9+/=]+)$/i.exec(text.trim()); if (m) { try { const d = Uint8Array.from(atob(m[1]), (c) => c.charCodeAt(0)); if (detectMsg(d) || (d[0] === 0x60) || (d[0] === 0xa1)) return 0.8; } catch { /* ignore */ } } }
    return 0;
  },
  parse(bytes, text, opts) {
    // header value form "NTLM xxx"
    let b = bytes;
    if (text) { const m = /^(?:NTLM|Negotiate)\s+([A-Za-z0-9+/=]+)$/i.exec(text.trim()); if (m) { try { b = Uint8Array.from(atob(m[1]), (c) => c.charCodeAt(0)); } catch { /* keep */ } } }
    if (b && (b[0] === 0x60 || b[0] === 0xa1) && !detectMsg(b)) return parseSpnego(b, opts);
    return parseNtlm(b, opts);
  },
};

// ---------------------------------------------------------------------------
// SPNEGO / GSSAPI (RFC 4178 / RFC 2743)
// ---------------------------------------------------------------------------
const MECH_NAMES = {
  '1.3.6.1.4.1.311.2.2.10': 'NTLMSSP',
  '1.2.840.48018.1.2.2': 'Kerberos 5 (MS legacy OID)',
  '1.2.840.113554.1.2.2': 'Kerberos 5',
  '1.2.840.113554.1.2.2.3': 'Kerberos 5 user-to-user',
  '1.3.6.1.5.5.2': 'SPNEGO',
  '1.3.6.1.5.2.5': 'IAKERB',
};
const NEG_RESULT = ['accept-completed', 'accept-incomplete', 'reject', 'request-mic'];

function gssWrapInner(b) {
  // GSSAPI token: [APPLICATION 0] { OID thisMech, innerToken }. Returns { mechOid, inner(offset,len) } or null.
  const { root } = parseDER(b);
  if (!root || root.cls !== 1 || root.num !== 0) return null;
  const kids = childrenOf(root);
  if (!kids.length || kids[0].num !== 6) return null;
  const mechOid = decodeOID(content(b, kids[0]));
  return { mechOid, rest: { start: kids[0].end, end: root.ce } };
}

function spnegoNode(res, b) {
  // b begins at 0x60 (GSSAPI) or 0xa1 (NegTokenResp)
  const kids = [];
  let negNode = null;
  let start = 0;
  if (b[0] === 0x60) {
    const w = gssWrapInner(b);
    if (w) {
      kids.push(node('GSSAPI mechanism', 'oid', w.mechOid, { note: MECH_NAMES[w.mechOid] || oidName(w.mechOid) }));
      if (w.mechOid !== '1.3.6.1.5.5.2') { res.warnings.push('GSSAPI token wraps ' + (MECH_NAMES[w.mechOid] || w.mechOid) + ', not SPNEGO.'); }
      const inner = parseDER(b, w.rest.start, w.rest.end).root;
      if (inner) { negNode = inner; start = inner.start; }
    }
  } else { negNode = parseDER(b, 0, b.length).root; start = 0; }

  if (!negNode) { res.warnings.push('No SPNEGO NegToken found.'); return kids; }
  // negNode is [0] NegTokenInit or [1] NegTokenResp
  const isInit = negNode.cls === 2 && negNode.num === 0;
  const isResp = negNode.cls === 2 && negNode.num === 1;
  const seq = childrenOf(negNode)[0];
  const label = isInit ? 'NegTokenInit' : isResp ? 'NegTokenResp' : 'NegToken';
  const sub = [];
  if (seq) {
    for (const field of childrenOf(seq)) {
      // context tags [0]..[3]
      if (field.cls !== 2) continue;
      if (isInit && field.num === 0) {
        // mechTypes SEQUENCE OF OID
        const list = childrenOf(childrenOf(field)[0] || field);
        const mechs = [];
        for (const o of list) if (o.num === 6) mechs.push(decodeOID(content(b, o)));
        sub.push(node('mechTypes', 'list', mechs.map((m) => MECH_NAMES[m] || m).join(', '), { raw: rng(field.start, field.end - field.start), children: mechs.map((m) => node(m, 'oid', MECH_NAMES[m] || oidName(m))) }));
      } else if (isInit && field.num === 2) {
        const oct = childrenOf(field)[0];
        if (oct) emitMechToken(res, sub, b, oct, opts2(res));
      } else if (isResp && field.num === 0) {
        const en = childrenOf(field)[0];
        const v = en ? content(b, en)[0] : 0;
        sub.push(node('negState', 'enum', NEG_RESULT[v] || String(v), { raw: rng(field.start, field.end - field.start) }));
      } else if (isResp && field.num === 1) {
        const o = childrenOf(field)[0];
        if (o && o.num === 6) sub.push(node('supportedMech', 'oid', decodeOID(content(b, o)), { note: MECH_NAMES[decodeOID(content(b, o))] }));
      } else if (isResp && field.num === 2) {
        const oct = childrenOf(field)[0];
        if (oct) emitMechToken(res, sub, b, oct, opts2(res));
      } else if (field.num === 3) {
        const oct = childrenOf(field)[0];
        if (oct) sub.push(node('mechListMIC', 'bytes', toHex(content(b, oct)), { raw: rng(oct.cs, oct.ce - oct.cs) }));
      }
    }
  }
  kids.push(node(label, 'spnego', undefined, { raw: rng(negNode.start, negNode.end - negNode.start), children: sub }));
  return kids;
}

function opts2() { return {}; }

function emitMechToken(res, sub, b, oct, _opts) {
  const tok = content(b, oct);
  const tnode = node('mechToken', 'bytes', tok.length + ' bytes', { raw: rng(oct.cs, oct.ce - oct.cs) });
  if (detectMsg(tok)) {
    const inner = parseNtlm(tok, {});
    tnode.value = 'NTLMSSP Type ' + detectMsg(tok);
    tnode.children = inner.tree.children;
    res.embedded.push({ label: 'SPNEGO mechToken (NTLMSSP)', bytes: tok, hint: 'ntlm' });
  } else if (tok[0] === 0x6e || tok[0] === 0x60) {
    // Kerberos AP-REQ wrapped in GSSAPI
    tnode.value = 'Kerberos GSS token';
    res.embedded.push({ label: 'SPNEGO mechToken (Kerberos)', bytes: tok, hint: 'kerberos' });
  } else {
    res.embedded.push({ label: 'SPNEGO mechToken', bytes: tok, hint: 'auto' });
  }
  sub.push(tnode);
}

export function parseSpnego(bytes, opts = {}) {
  const res = result('SPNEGO token');
  const b = bytes;
  if (!b || (b[0] !== 0x60 && b[0] !== 0xa1)) { res.warnings.push('Not a SPNEGO / GSSAPI token (expected a GSSAPI application tag 0x60 or NegTokenResp 0xa1).'); return res; }
  try {
    res.tree.children = spnegoNode(res, b);
    res.ok = res.tree.children.length > 0;
    const init = res.tree.children.find((n) => n.type === 'spnego');
    sum(res, 'Token', init ? init.key : 'SPNEGO');
    const mt = init && init.children.find((n) => n.key === 'mechTypes');
    if (mt) sum(res, 'Mechanisms', mt.value);
  } catch (e) {
    res.warnings.push('Partial parse: ' + (e && e.message ? e.message : e));
  }
  return res;
}

const spnegoViewer = {
  id: 'spnego',
  label: 'SPNEGO / GSSAPI token',
  group: 'Network auth',
  detect(bytes, text) {
    let b = bytes;
    if (text) { const m = /^(?:Negotiate|NTLM)\s+([A-Za-z0-9+/=]+)$/i.exec(text.trim()); if (m) { try { b = Uint8Array.from(atob(m[1]), (c) => c.charCodeAt(0)); } catch { /* ignore */ } } }
    if (b && (b[0] === 0x60 || b[0] === 0xa1) && b.length > 8) {
      const w = b[0] === 0x60 ? gssWrapInner(b) : { mechOid: '1.3.6.1.5.5.2' };
      if (w && (w.mechOid === '1.3.6.1.5.5.2' || b[0] === 0xa1)) return 0.85;
      if (w) return 0.3;
    }
    return 0;
  },
  parse(bytes, text, opts) {
    let b = bytes;
    if (text) { const m = /^(?:Negotiate|NTLM)\s+([A-Za-z0-9+/=]+)$/i.exec(text.trim()); if (m) { try { b = Uint8Array.from(atob(m[1]), (c) => c.charCodeAt(0)); } catch { /* keep */ } } }
    return parseSpnego(b, opts);
  },
};

export const VIEWERS = [ntlmViewer, spnegoViewer];

export const PARAMS = {
  viewersNtlmType2: { type: 'string', label: 'Type 2 server challenge', description: 'The 8-byte server challenge (hex) or the base64 Type 2 message, needed to emit the crackable NetNTLM hash from a Type 3', default: '', placeholder: '0123456789abcdef' },
};

function type2Opts(challenge) {
  const c = String(challenge || '').trim();
  if (!c) return {};
  // Allow a full base64 Type 2 message: extract its challenge.
  if (/^[A-Za-z0-9+/=]{20,}$/.test(c) && c.length % 4 === 0) {
    try { const d = Uint8Array.from(atob(c), (ch) => ch.charCodeAt(0)); if (detectMsg(d) === 2) return { type2: toHex(d.subarray(24, 32)) }; } catch { /* ignore */ }
  }
  return { type2: c };
}

export const OPS = [
  { id: 'ntlm_message_view', name: 'NTLM Message Viewer', category: 'security', func: viewerOp(ntlmViewer, 'NTLM Message Viewer', type2Opts), params: ['viewersNtlmType2'] },
  { id: 'spnego_token_view', name: 'SPNEGO / GSSAPI Token Viewer', category: 'security', func: viewerOp(spnegoViewer, 'SPNEGO / GSSAPI Token Viewer'), params: [] },
];
