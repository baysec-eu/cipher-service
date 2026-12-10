// Central redaction for every textual output of the capture pack.
// Two layers:
//  1. streamRanges(): byte ranges of authentication material inside reassembled
//     streams / datagrams (line protocols, HTTP headers and parameters, Telnet
//     typed input after login prompts, LDAP simple binds, SNMP communities,
//     NTLMSSP and Kerberos blobs). Used by follow-stream and by the parsers.
//  2. redactText(): pattern layer applied to the final text of every report.
// Masks are fixed width ("****") and never reveal the original length.
import { readTLV } from '../binary/derReader.js';

export const MASK = '****';

const NAME_WORDS = 'pass(?:word|wd|phrase|code)?|pwd|passwd|token|access_?token|refresh_?token|id_?token|auth_?token|csrf_?token|xsrf_?token|secret|client_?secret|key|api_?key|apikey|private_?key|access_?key|secret_?key|session(?:_?id|_?token|_?key)?|sess|sid|ssid_?token|auth|authorization|signature|sig|credentials?|otp|pin|user(?:name|_?id)?|login|email';
export const SENSITIVE_NAME = new RegExp(`^(?:.*[_.\\-\\[])?(?:${NAME_WORDS})\\]?$`, 'i');
export const SENSITIVE_HEADER = /^(?:authorization|proxy-authorization|cookie|set-cookie|set-cookie2|www-authenticate|proxy-authenticate|x-api-key|api-key|apikey|x-apikey|x-auth(?:-[\w-]+)?|[\w-]*-token|[\w-]*-secret|[\w-]*-api-key|[\w-]*-apikey|x-session[\w-]*|x-amz-security-token|x-goog-api-key|x-functions-key|ocp-apim-subscription-key|private-token|x-csrftoken)$/i;
const AUTH_SCHEMES = /^(basic|bearer|digest|ntlm|negotiate|kerberos|token|aws4-hmac-sha256|hoba|mutual|scram-sha-1|scram-sha-256|vapid|dpop|apikey)\b/i;
const SASL_MECH = /^(plain|login|xoauth2|oauthbearer|cram-md5|digest-md5|ntlm|gssapi|external|scram-[\w-]+|anonymous|srp)$/i;

export function isSensitiveHeader(name) { return SENSITIVE_HEADER.test(String(name).trim()); }
export function maskHeaderValue(v) {
  const m = String(v).trim().match(AUTH_SCHEMES);
  return m ? `${m[1]} ${MASK}` : MASK;
}

// ---------------------------------------------------------------------------
// Text layer
// ---------------------------------------------------------------------------
const RE_HEADER = /^([ \t>]*(?:frame \d+ > |> |< )?)([A-Za-z0-9][\w-]*)([ \t]*:[ \t]*)(.*)$/gm;
const RE_USERINFO = /\b([a-z][a-z0-9+.-]{1,15}:\/\/)([^/\s@:"'<>]+)(?::[^/\s@"'<>]*)?@/gi;
const RE_PARAM = /(^|[?&;\s"'(,{])([A-Za-z0-9_.\-[\]]{1,64})=([^&\s#"'<>;,)}]*)/g;
const RE_JSON = /("([A-Za-z0-9_.\-]{1,64})"\s*:\s*)"((?:[^"\\]|\\.)*)"/g;
const RE_SASL = /\b(AUTH(?:ENTICATE)?[ \t]+)([\w-]+)([ \t]+)([^\s*][^\r\n]*)/gi;
const RE_VERB = /(^|> |\n)([ \t]*)(USER|PASS|ACCT|APOP)([ \t]+)(?!\*\*\*\*)([^\r\n]+)/gi;
const RE_IMAP_LOGIN = /(^|> |\n)([ \t]*[A-Za-z0-9.]+[ \t]+LOGIN[ \t]+)(?!\*\*\*\*)([^\r\n]+)/gi;

export function redactText(s) {
  if (typeof s !== 'string' || !s) return s;
  let out = s.replace(RE_HEADER, (all, pre, name, sep, val) => (isSensitiveHeader(name) && val.trim() && !val.trim().startsWith(MASK) && !/^\S+ \*\*\*\*/.test(val.trim()) ? `${pre}${name}${sep}${maskHeaderValue(val)}` : all));
  out = out.replace(RE_USERINFO, (all, scheme) => `${scheme}${MASK}@`);
  out = out.replace(RE_PARAM, (all, pre, name, val) => (val && !val.startsWith(MASK) && SENSITIVE_NAME.test(name) ? `${pre}${name}=${MASK}` : all));
  out = out.replace(RE_JSON, (all, head, name, val) => (val && !val.startsWith(MASK) && SENSITIVE_NAME.test(name) ? `${head}"${MASK}"` : all));
  out = out.replace(RE_SASL, (all, a, mech, sp, rest) => (SASL_MECH.test(mech) && !rest.trim().split(/\s+/).every((w) => SASL_MECH.test(w) || w === '****') ? `${a}${mech}${sp}${MASK}` : all));
  out = out.replace(RE_VERB, (all, pre, ws, verb, sp) => `${pre}${ws}${verb}${sp}${MASK}`);
  out = out.replace(RE_IMAP_LOGIN, (all, pre, head) => `${pre}${head}${MASK}`);
  return out;
}

// Redact a value used inside a URL / free text field (no header context).
export function redactInline(s) { return redactText(s); }

// ---------------------------------------------------------------------------
// Stream layer: byte ranges
// ---------------------------------------------------------------------------
function latin1(b, s, e) { let o = ''; for (let i = s; i < e; i++) o += String.fromCharCode(b[i]); return o; }

class Ranges {
  constructor() { this.r = [[], []]; }
  add(dir, s, e) { if (e > s) this.r[dir].push([s, e]); }
  merged(dir) {
    const a = this.r[dir].sort((x, y) => x[0] - y[0]);
    const out = [];
    for (const x of a) { const l = out[out.length - 1]; if (l && x[0] <= l[1]) l[1] = Math.max(l[1], x[1]); else out.push([x[0], x[1]]); }
    return out;
  }
}

// Rules applied to one complete line (text = latin1 of the bytes, base = offset of first byte).
function lineRules(text, base, dir, R, st8, bodyOnly = false) {
  let m;
  // HTTP-style header
  if ((m = text.match(/^([A-Za-z0-9][\w-]*)([ \t]*:[ \t]*)(.*)$/)) && isSensitiveHeader(m[1]) && m[3].trim()) {
    let off = m[1].length + m[2].length;
    const sch = m[3].match(AUTH_SCHEMES);
    if (sch) off += sch[0].length + (m[3].slice(sch[0].length).match(/^[ \t]*/)[0].length);
    R.add(dir, base + off, base + text.length);
    return;
  }
  // URL userinfo anywhere
  RE_USERINFO.lastIndex = 0;
  while ((m = RE_USERINFO.exec(text))) { const s = m.index + m[1].length; R.add(dir, base + s, base + m.index + m[0].length - 1); }
  // name=value parameters (query strings, form bodies, Location / Referer)
  const pre = /(^|[?&;\s"'(,{])([A-Za-z0-9_.\-[\]]{1,64})=([^&\s#"'<>;,)}]*)/g;
  while ((m = pre.exec(text))) if (m[3] && SENSITIVE_NAME.test(m[2])) { const s = m.index + m[1].length + m[2].length + 1; R.add(dir, base + s, base + s + m[3].length); }
  const pj = /("([A-Za-z0-9_.\-]{1,64})"\s*:\s*)"((?:[^"\\]|\\.)*)"/g;
  while ((m = pj.exec(text))) if (m[3] && SENSITIVE_NAME.test(m[2])) { const s = m.index + m[1].length + 1; R.add(dir, base + s, base + s + m[3].length); }
  if (bodyOnly) return;
  if (dir !== 0) {
    // server side: SASL / literal continuation prompts
    if (/^(334(?: |$)|\+(?: |$)(?!OK))/.test(text) && !/^\+OK/i.test(text)) st8.prompt = true;
    return;
  }
  // client side
  const t = text;
  if (st8.literal) {
    R.add(dir, base, base + t.length);
    st8.literal = /\{\d+\+?\}$/.test(t);
    return;
  }
  if (st8.prompt) {
    st8.prompt = false;
    if (/^[A-Za-z0-9+/=]*$/.test(t) || t === '*' || !/^[A-Za-z]+( |$)/.test(t) || /^[A-Za-z0-9+/]{8,}={0,2}$/.test(t)) { R.add(dir, base, base + t.length); return; }
  }
  if ((m = t.match(/^(USER|PASS|ACCT)([ \t]+)(.+)$/i))) { const s = m[1].length + m[2].length; R.add(dir, base + s, base + t.length); return; }
  if ((m = t.match(/^(APOP)([ \t]+)(.+)$/i))) { const s = m[1].length + m[2].length; R.add(dir, base + s, base + t.length); return; }
  if ((m = t.match(/^([A-Za-z0-9.]+[ \t]+LOGIN[ \t]+)(.+)$/i))) { R.add(dir, base + m[1].length, base + t.length); st8.literal = /\{\d+\+?\}$/.test(t); return; }
  if ((m = t.match(/^((?:[A-Za-z0-9.]+[ \t]+)?AUTH(?:ENTICATE)?[ \t]+)([\w-]+)(?:([ \t]+)(.+))?$/i))) {
    if (/^(tls|ssl)$/i.test(m[2])) return;
    if (m[4]) R.add(dir, base + m[1].length + m[2].length + m[3].length, base + t.length);
    st8.authPending = true;
    return;
  }
  if (st8.authPending && /^[A-Za-z0-9+/=]{4,}$/.test(t)) { R.add(dir, base, base + t.length); return; }
  st8.authPending = false;
}

const PROMPT_RE = /(login|username|user name|user|password|passphrase|passcode|pass code|pin)\s*:\s*$/i;

// Text-protocol scan over the interleaved chunk sequence (both directions).
function textRanges(chunks, R) {
  const cur = [0, 1].map(() => ({ start: 0, text: '', binary: false, bodyLeft: 0, bodyText: '', bodyStart: 0, clen: 0, inHeaders: false }));
  const st8 = { prompt: false, literal: false, authPending: false, typed: false, typedStart: [0, 0] };
  const offs = [0, 0];
  for (const c of chunks) {
    if (!c.data || !c.data.length) continue;
    const dir = c.dir, b = c.data;
    const L = cur[dir];
    let o = offs[dir];
    for (let i = 0; i < b.length; i++, o++) {
      const ch = b[i];
      if (L.bodyLeft > 0) {
        // HTTP message body of known length: checked as one unit for name=value / JSON fields
        if (L.bodyLeft > 0 && !L.bodyText.length) L.bodyStart = o;
        if (L.bodyText.length < 65536) L.bodyText += String.fromCharCode(ch);
        L.bodyLeft--;
        if (L.bodyLeft === 0) { lineRules(L.bodyText, L.bodyStart, dir, R, { prompt: false, literal: false, authPending: false }, true); L.bodyText = ''; L.start = o + 1; L.text = ''; }
        continue;
      }
      if (ch === 10) {
        let text = L.text;
        if (text.endsWith('\r')) text = text.slice(0, -1);
        if (st8.typed && dir === 0) {
          R.add(0, st8.typedStart[0], o - (L.text.endsWith('\r') ? 1 : 0));
          R.add(1, st8.typedStart[1], offs[1]);
          st8.typed = false;
        } else if (!L.binary) lineRules(text, L.start, dir, R, st8);
        if (!L.binary) {
          const cl = text.match(/^content-length[ \t]*:[ \t]*(\d+)\s*$/i);
          if (cl) L.clen = +cl[1];
          else if (/^(HTTP\/1\.\d \d{3}|[A-Z-]+ \S+ HTTP\/1\.\d$)/.test(text)) { L.clen = 0; L.inHeaders = true; }
          else if (text === '' && L.inHeaders) { L.inHeaders = false; if (L.clen > 0) { L.bodyLeft = L.clen; L.bodyText = ''; } L.clen = 0; }
        }
        L.start = o + 1; L.text = ''; L.binary = false;
        continue;
      }
      if (!L.binary) {
        if (L.text.length > 16384) { L.binary = true; L.text = ''; }
        else L.text += String.fromCharCode(ch);
      }
    }
    offs[dir] = o;
    // prompt without newline (Telnet style): mask typed input until the client's newline
    if (dir === 1 && !st8.typed && !L.binary && PROMPT_RE.test(L.text.replace(/\xff[\xfb-\xfe]./g, ''))) {
      st8.typed = true; st8.typedStart = [offs[0], offs[1]];
      // the client may have started a partial line already
      st8.typedStart[0] = cur[0].start + cur[0].text.length;
    }
  }
  // stream ended inside typed input
  if (st8.typed) { R.add(0, st8.typedStart[0], offs[0]); R.add(1, st8.typedStart[1], offs[1]); }
}

// NTLMSSP CHALLENGE / AUTHENTICATE messages anywhere in a buffer
function ntlmRanges(b, dir, R) {
  for (let i = 0; i + 12 <= b.length; i++) {
    if (b[i] !== 0x4e || b[i + 1] !== 0x54 || b[i + 2] !== 0x4c || b[i + 3] !== 0x4d || b[i + 4] !== 0x53 || b[i + 5] !== 0x53 || b[i + 6] !== 0x50 || b[i + 7] !== 0) continue;
    const t = b[i + 8];
    if (t === 2) R.add(dir, i + 12, Math.min(b.length, i + 56));
    else if (t === 3) {
      let end = 64;
      for (const fo of [12, 20, 28, 36, 44, 52]) {
        if (i + fo + 8 > b.length) break;
        const len = b[i + fo] | (b[i + fo + 1] << 8), off = (b[i + fo + 4] | (b[i + fo + 5] << 8) | (b[i + fo + 6] << 16)) >>> 0;
        if (off + len <= 1 << 20) end = Math.max(end, off + len);
      }
      R.add(dir, i + 12, Math.min(b.length, i + end));
    }
    i += 8;
  }
}

// BER walk: mask simple-bind name/password (LDAP) or long OCTET STRINGs and principal names (Kerberos)
function berWalk(b, s, e, depth, visit) {
  let p = s;
  while (p < e && depth < 40) {
    const n = readTLV(b, p, e);
    if (!n || n.end <= p) return;
    visit(n);
    if (n.constructed) berWalk(b, n.cs, n.ce, depth + 1, visit);
    p = n.end;
  }
}
function ldapRanges(b, dir, R) {
  let p = 0;
  while (p < b.length) {
    const m = readTLV(b, p, b.length);
    if (!m || m.num !== 16 || m.end <= p) break;
    const id = readTLV(b, m.cs, m.ce);
    const op = id && readTLV(b, id.end, m.ce);
    if (op && op.cls === 1 && op.num === 0) {
      const ver = readTLV(b, op.cs, op.ce);
      const name = ver && readTLV(b, ver.end, op.ce);
      const auth = name && readTLV(b, name.end, op.ce);
      if (name) R.add(dir, name.cs, name.ce);
      if (auth) R.add(dir, auth.cs, auth.ce);
    }
    p = m.end;
  }
}
function kerberosRanges(b, s, e, dir, R) {
  berWalk(b, s, e, 0, (n) => {
    if (n.cls === 0 && n.num === 4 && !n.constructed && n.len >= 16) R.add(dir, n.cs, n.ce);
    if (n.cls === 0 && n.num === 27) R.add(dir, n.cs, n.ce);
  });
}
function snmpRanges(b, dir, R, base = 0) {
  const m = readTLV(b, 0, b.length);
  if (!m || m.num !== 16) return;
  const v = readTLV(b, m.cs, m.ce);
  const c = v && readTLV(b, v.end, m.ce);
  if (v && c && c.num === 4 && v.num === 2) R.add(dir, base + c.cs, base + c.ce);
}

// Full redaction ranges for a TCP stream (offsets per direction).
export function streamRanges(st, dirBufs) {
  if (st._ranges) return st._ranges;
  const R = new Ranges();
  textRanges(st.chunks, R);
  const ports = [st.sport, st.cport];
  for (let dir = 0; dir < 2; dir++) {
    const b = dirBufs(dir);
    if (!b.length) continue;
    ntlmRanges(b, dir, R);
    if (st.app === 'ldap' || ports.includes(389) || ports.includes(3268)) ldapRanges(b, dir, R);
    if (st.app === 'kerberos' || ports.includes(88)) kerberosRanges(b, 0, b.length, dir, R);
  }
  st._ranges = [R.merged(0), R.merged(1)];
  return st._ranges;
}

// Ranges for one UDP datagram (offsets inside the datagram).
export function datagramRanges(data, ports) {
  const R = new Ranges();
  if (ports.includes(161) || ports.includes(162)) snmpRanges(data, 0, R);
  if (ports.includes(88)) kerberosRanges(data, 0, data.length, 0, R);
  if (ports.includes(389)) ldapRanges(data, 0, R);
  ntlmRanges(data, 0, R);
  textRanges([{ dir: 0, data }], R);
  // lines of a datagram are also checked as server-side text (headers, parameters)
  return R.merged(0);
}

// Replace ranges inside one chunk [off, off+len) with MASK (once per range start).
export function maskChunk(data, off, ranges) {
  if (!ranges.length) return data;
  const end = off + data.length;
  let any = false;
  for (const [s, e] of ranges) if (s < end && e > off) { any = true; break; }
  if (!any) return data;
  const parts = [];
  let p = off;
  const maskBytes = new TextEncoder().encode(MASK);
  for (const [s, e] of ranges) {
    if (e <= p || s >= end) continue;
    if (s > p) parts.push(data.subarray(p - off, s - off));
    if (s >= off) parts.push(maskBytes);
    p = Math.min(end, e);
  }
  if (p < end) parts.push(data.subarray(p - off));
  const n = parts.reduce((a, x) => a + x.length, 0);
  const out = new Uint8Array(n);
  let q = 0; for (const x of parts) { out.set(x, q); q += x.length; }
  return out;
}

// Length-preserving variant (masked bytes become NUL) for parsers.
export function nulMask(buf, ranges) {
  if (!ranges.length) return buf;
  const out = buf.slice();
  for (const [s, e] of ranges) out.fill(0, Math.max(0, s), Math.min(out.length, e));
  return out;
}

export function redactBytesAsText(bytes) {
  // for carved text objects: returns { bytes, changed }
  let s = '';
  for (let i = 0; i < bytes.length; i++) s += String.fromCharCode(bytes[i]);
  const r = redactText(s);
  if (r === s) return { bytes, changed: false };
  const out = new Uint8Array(r.length);
  for (let i = 0; i < r.length; i++) out[i] = r.charCodeAt(i) & 0xff;
  return { bytes: out, changed: true };
}

void latin1;
