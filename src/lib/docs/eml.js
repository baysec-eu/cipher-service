/**
 * Email triage (category 'document_analysis'): RFC 5322 / MIME (.eml),
 * Outlook .msg (through the compound file reader in cfb.js) and TNEF
 * (winmail.dat). Static only: nothing is rendered or fetched.
 */

import {
  inputBytes, safeReport, title, section, kv, hashes, sniffMagic, toDataUrl, latin1, latin1ToBytes, utf16le,
  utf8, decodeCharset, u16le, u32le, filetime, pushWarnings, pushFindings, printable, classifyName, fmtSize, parseZip,
} from './triageUtils.js';
import { parseCFB, readStream, childrenOf } from './cfb.js';
import { guardOps } from './triageUtils.js';
import { trimEndNul, trimEndSet } from '../util/trimEnd.js';

// ===========================================================================
// header helpers
// ===========================================================================
function b64ToBytes(s) {
  const clean = s.replace(/[^A-Za-z0-9+/]/g, '');
  const out = new Uint8Array(Math.floor((clean.length * 3) / 4));
  const T = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
  let buf = 0, bits = 0, p = 0;
  for (let i = 0; i < clean.length; i++) {
    buf = (buf << 6) | T.indexOf(clean[i]); bits += 6;
    if (bits >= 8) { bits -= 8; out[p++] = (buf >> bits) & 0xff; }
  }
  return out.subarray(0, p);
}

function qpToBytes(s, headerMode = false) {
  const out = [];
  for (let i = 0; i < s.length; i++) {
    const c = s[i];
    if (c === '=') {
      if (s[i + 1] === '\r' && s[i + 2] === '\n') { i += 2; continue; }
      if (s[i + 1] === '\n') { i += 1; continue; }
      const h = s.substr(i + 1, 2);
      if (/^[0-9A-Fa-f]{2}$/.test(h)) { out.push(parseInt(h, 16)); i += 2; continue; }
      // soft break with trailing whitespace
      const m = /^=[ \t]+\r?\n/.exec(s.slice(i, i + 80));
      if (m) { i += m[0].length - 1; continue; }
      out.push(61); continue;
    }
    if (headerMode && c === '_') { out.push(32); continue; }
    out.push(c.charCodeAt(0) & 0xff);
  }
  return Uint8Array.from(out);
}

/** Decode RFC 2047 encoded-words; whitespace between adjacent encoded words is dropped. */
export function decodeEncodedWords(s) {
  const raw = String(s);
  return raw.replace(/(=\?[^?\s]+\?[BbQq]\?[^?\s]*\?=)(\s+(?==\?[^?\s]+\?[BbQq]\?[^?\s]*\?=))?/g, (m, word) => {
    const mm = /^=\?([^?*]+)(?:\*[^?]*)?\?([BbQq])\?([^?]*)\?=$/.exec(word);
    if (!mm) return m;
    const bytes = mm[2].toUpperCase() === 'B' ? b64ToBytes(mm[3]) : qpToBytes(mm[3], true);
    return decodeCharset(bytes, mm[1]);
  });
}

/** Header parameters with RFC 2231 continuations / charsets. */
export function parseParams(value) {
  const res = { value: '', params: {} };
  const s = String(value || '');
  let i = 0;
  const readToken = () => { const st = i; while (i < s.length && s[i] !== ';') { if (s[i] === '"') { i++; while (i < s.length && s[i] !== '"') { if (s[i] === '\\') i++; i++; } } i++; } return s.slice(st, i); };
  res.value = readToken().trim().toLowerCase();
  const raw = {};
  while (i < s.length) {
    i++;
    const part = readToken();
    const eq = part.indexOf('=');
    if (eq < 0) continue;
    const k = part.slice(0, eq).trim().toLowerCase();
    let v = part.slice(eq + 1).trim();
    if (v.startsWith('"')) v = v.slice(1, v.endsWith('"') ? -1 : undefined).replace(/\\(.)/g, '$1');
    raw[k] = v;
  }
  const cont = {};
  for (const [k, v] of Object.entries(raw)) {
    const m = /^([^*]+)\*(\d+)(\*?)$/.exec(k) || /^([^*]+)(\*)$/.exec(k);
    if (m && m.length === 4) { (cont[m[1]] = cont[m[1]] || []).push({ n: +m[2], enc: m[3] === '*', v }); continue; }
    if (m && m.length === 3) { (cont[m[1]] = cont[m[1]] || []).push({ n: 0, enc: true, v }); continue; }
    res.params[k] = decodeEncodedWords(v);
  }
  for (const [k, parts] of Object.entries(cont)) {
    parts.sort((a, b) => a.n - b.n);
    let charset = 'utf-8';
    const bytes = [];
    parts.forEach((p, idx) => {
      let v = p.v;
      if (p.enc && idx === 0) { const m = /^([^']*)'[^']*'(.*)$/.exec(v); if (m) { charset = m[1] || 'utf-8'; v = m[2]; } }
      if (p.enc) { for (let j = 0; j < v.length; j++) { if (v[j] === '%' && /^[0-9A-Fa-f]{2}$/.test(v.substr(j + 1, 2))) { bytes.push(parseInt(v.substr(j + 1, 2), 16)); j += 2; } else bytes.push(v.charCodeAt(j) & 0xff); } } else for (let j = 0; j < v.length; j++) bytes.push(v.charCodeAt(j) & 0xff);
    });
    res.params[k] = decodeCharset(Uint8Array.from(bytes), charset);
    res.params[k + ' (RFC 2231)'] = true;
  }
  return res;
}

function splitHeaderBody(str) {
  const m = /\r?\n\r?\n/.exec(str);
  if (!m) return { head: str, body: '' };
  return { head: str.slice(0, m.index), body: str.slice(m.index + m[0].length) };
}

function parseHeaders(head) {
  const lines = head.split(/\r?\n/);
  const out = [];
  for (const line of lines) {
    if (/^[ \t]/.test(line) && out.length) { out[out.length - 1].raw += '\n' + line; continue; }
    const idx = line.indexOf(':');
    if (idx <= 0) { if (line.trim() && out.length) out[out.length - 1].raw += '\n' + line; continue; }
    out.push({ name: line.slice(0, idx).trim(), raw: line.slice(idx + 1) });
  }
  for (const h of out) {
    const unfolded = h.raw.replace(/\r?\n(?=[ \t])/g, '').trim();
    // header bytes are latin1-mapped: reinterpret as UTF-8 when valid (RFC 6532)
    let text = unfolded;
    if (/[\x80-\xff]/.test(unfolded)) { const u = utf8(latin1ToBytes(unfolded)); if (!u.includes('\ufffd')) text = u; }
    h.value = text;
    h.decoded = decodeEncodedWords(text);
  }
  return out;
}

const hget = (hs, name) => { const h = hs.find((x) => x.name.toLowerCase() === name.toLowerCase()); return h ? h.decoded : undefined; };
const hall = (hs, name) => hs.filter((x) => x.name.toLowerCase() === name.toLowerCase());

/** Parse an address list into [{name, address}]. */
export function parseAddresses(s) {
  if (!s) return [];
  const out = [];
  let cur = '', depthQ = false, depthA = 0, depthC = 0;
  const parts = [];
  for (const ch of String(s)) {
    if (ch === '"' && depthC === 0) depthQ = !depthQ;
    else if (!depthQ && ch === '(') depthC++;
    else if (!depthQ && ch === ')') depthC = Math.max(0, depthC - 1);
    else if (!depthQ && depthC === 0 && ch === '<') depthA++;
    else if (!depthQ && depthC === 0 && ch === '>') depthA = Math.max(0, depthA - 1);
    if (ch === ',' && !depthQ && !depthA && !depthC) { parts.push(cur); cur = ''; continue; }
    cur += ch;
  }
  if (cur.trim()) parts.push(cur);
  for (const p of parts) {
    const m = /^(.*?)<([^>]*)>\s*(\(.*\))?\s*$/.exec(p.trim());
    if (m) out.push({ name: m[1].trim().replace(/^"|"$/g, '').replace(/\\(.)/g, '$1'), address: m[2].trim() });
    else {
      const c = /^([^\s(]+)\s*(?:\((.*)\))?$/.exec(p.trim());
      out.push({ name: c && c[2] ? c[2] : '', address: c ? c[1] : p.trim() });
    }
  }
  return out;
}

const domainOf = (addr) => { const m = /@([^@>\s]+)$/.exec(String(addr || '').trim()); return m ? m[1].toLowerCase().replace(/\.$/, '') : ''; };

// ---------------------------------------------------------------------------
// lookalike / confusable domains
// ---------------------------------------------------------------------------
const CONFUSABLE = {
  'а': 'a', 'е': 'e', 'о': 'o', 'р': 'p', 'с': 'c', 'у': 'y', 'х': 'x', 'і': 'i', 'ј': 'j', 'ѕ': 's', 'ԁ': 'd', 'һ': 'h', 'ӏ': 'l', 'ɡ': 'g', 'ԛ': 'q', 'ԝ': 'w', 'ү': 'y', 'к': 'k', 'м': 'm', 'н': 'h', 'т': 't', 'в': 'b', 'п': 'n',
  'ο': 'o', 'α': 'a', 'ν': 'v', 'ρ': 'p', 'τ': 't', 'ι': 'i', 'κ': 'k', 'ε': 'e', 'υ': 'u', 'χ': 'x', 'ω': 'w', 'β': 'b', 'η': 'n', 'μ': 'u',
  'ı': 'i', 'ł': 'l', 'ß': 'ss', 'à': 'a', 'á': 'a', 'â': 'a', 'ã': 'a', 'ä': 'a', 'å': 'a', 'è': 'e', 'é': 'e', 'ê': 'e', 'ë': 'e', 'ì': 'i', 'í': 'i', 'î': 'i', 'ï': 'i', 'ò': 'o', 'ó': 'o', 'ô': 'o', 'õ': 'o', 'ö': 'o', 'ù': 'u', 'ú': 'u', 'û': 'u', 'ü': 'u', 'ý': 'y', 'ñ': 'n', 'ç': 'c', 'ś': 's', 'ź': 'z', 'ż': 'z', 'ą': 'a', 'ę': 'e', 'ć': 'c', 'ń': 'n',
};

function punyDecodeLabel(label) {
  if (!/^xn--/i.test(label)) return label;
  const input = label.slice(4);
  const base = 36, tMin = 1, tMax = 26, skew = 38, damp = 700;
  let n = 128, i = 0, bias = 72;
  const d = input.lastIndexOf('-');
  const output = d > 0 ? Array.from(input.slice(0, d)) : [];
  let p = d > 0 ? d + 1 : 0;
  const adapt = (delta, num, first) => { delta = first ? Math.floor(delta / damp) : delta >> 1; delta += Math.floor(delta / num); let k = 0; while (delta > ((base - tMin) * tMax) >> 1) { delta = Math.floor(delta / (base - tMin)); k += base; } return k + Math.floor(((base - tMin + 1) * delta) / (delta + skew)); };
  let guard = 0;
  while (p < input.length && guard++ < 1000) {
    const oldi = i;
    let w = 1;
    for (let k = base; ; k += base) {
      if (p >= input.length) return label;
      const c = input.charCodeAt(p++);
      const digit = c - 48 < 10 ? c - 22 : c - 65 < 26 ? c - 65 : c - 97 < 26 ? c - 97 : base;
      if (digit >= base) return label;
      i += digit * w;
      const t = k <= bias ? tMin : k >= bias + tMax ? tMax : k - bias;
      if (digit < t) break;
      w *= base - t;
      if (w > 1e12) return label;
    }
    bias = adapt(i - oldi, output.length + 1, oldi === 0);
    n += Math.floor(i / (output.length + 1));
    i %= output.length + 1;
    output.splice(i++, 0, String.fromCodePoint(n));
  }
  return output.join('');
}
export function punyDecodeDomain(d) { return String(d).split('.').map(punyDecodeLabel).join('.'); }

export function domainSkeleton(d) {
  let s = punyDecodeDomain(d).toLowerCase();
  s = Array.from(s).map((c) => CONFUSABLE[c] || c).join('');
  return s.replace(/rn/g, 'm').replace(/vv/g, 'w').replace(/0/g, 'o').replace(/[1|]/g, 'l').replace(/cl/g, 'd').replace(/5/g, 's');
}

function registrable(d) {
  const parts = d.split('.');
  if (parts.length <= 2) return d;
  const sl = parts[parts.length - 2];
  if (parts[parts.length - 1].length === 2 && ['co', 'com', 'org', 'net', 'gov', 'ac', 'edu'].includes(sl)) return parts.slice(-3).join('.');
  return parts.slice(-2).join('.');
}

// ===========================================================================
// Received chain
// ===========================================================================
function parseReceived(v) {
  const s = v.replace(/\s+/g, ' ');
  const semi = s.lastIndexOf(';');
  const main = semi >= 0 ? s.slice(0, semi) : s;
  const dateStr = semi >= 0 ? s.slice(semi + 1).trim() : '';
  const pick = (re) => { const m = re.exec(main); return m ? m[1] : ''; };
  const fromM = /\bfrom\s+(\S+)(?:\s+\(([^()]*(?:\([^()]*\)[^()]*)*)\))?/i.exec(main);
  const ip = /\[((?:\d{1,3}\.){3}\d{1,3}|[0-9a-fA-F:]{3,}(?:[.\d]*)?)\]/.exec(fromM ? fromM[0] : main) || /\b((?:\d{1,3}\.){3}\d{1,3})\b/.exec(fromM ? fromM[0] : '');
  const t = Date.parse(dateStr.replace(/\([^)]*\)/g, '').trim());
  return { from: fromM ? fromM[1] : '', fromDetail: fromM && fromM[2] ? fromM[2] : '', ip: ip ? ip[1] : '', by: pick(/\bby\s+(\S+)/i), with: pick(/\bwith\s+(\S+)/i), id: pick(/\bid\s+<?([^\s>;]+)/i), for: pick(/\bfor\s+<?([^\s>;]+)>?/i), date: dateStr, time: isNaN(t) ? null : t, raw: v };
}

// ===========================================================================
// MIME
// ===========================================================================
function decodeBody(body, cte) {
  const e = String(cte || '7bit').toLowerCase().trim();
  if (e === 'base64') return b64ToBytes(body);
  if (e === 'quoted-printable') return qpToBytes(body);
  if (e === 'x-uuencode' || e === 'uuencode') return uudecode(body).data || latin1ToBytes(body);
  return latin1ToBytes(body);
}

function uudecode(text) {
  const m = /^begin\s+(\d{3,4})\s+(.+)$/m.exec(text);
  if (!m) return { data: null };
  const lines = text.slice(m.index + m[0].length).split(/\r?\n/);
  const out = [];
  for (const line of lines) {
    if (/^end\s*$/.test(line)) break;
    if (!line) continue;
    const n = (line.charCodeAt(0) - 32) & 63;
    if (n === 0) continue;
    const bytes = [];
    for (let i = 1; i + 3 < line.length + 3; i += 4) {
      const c = [0, 1, 2, 3].map((k) => ((line.charCodeAt(i + k) || 32) - 32) & 63);
      bytes.push((c[0] << 2) | (c[1] >> 4), ((c[1] & 15) << 4) | (c[2] >> 2), ((c[2] & 3) << 6) | c[3]);
    }
    for (let k = 0; k < n && k < bytes.length; k++) out.push(bytes[k] & 255);
  }
  return { name: m[2].trim(), mode: m[1], data: Uint8Array.from(out) };
}

function parseEntity(str, path, depth, ctx) {
  const { head, body } = splitHeaderBody(str);
  // RFC 5322 limits a header line to 998 characters; very long lines are a
  // parser-confusion / resource trick
  let longest = 0;
  for (const ln of head.split(/\r?\n/)) if (ln.length > longest) longest = ln.length;
  if (longest > 998) ctx.warnings.push('header line of ' + longest + ' characters in part ' + path + ' (RFC 5322 allows 998); some mail software truncates or rejects it');
  const headers = parseHeaders(head);
  const ctRaw = hget(headers, 'Content-Type') || (ctx.parentDigest ? 'message/rfc822' : 'text/plain');
  const ct = parseParams(ctRaw);
  const cd = parseParams(hget(headers, 'Content-Disposition') || '');
  const cte = (hget(headers, 'Content-Transfer-Encoding') || '7bit').toLowerCase().trim();
  const part = { path, headers, contentType: ct.value || 'text/plain', params: ct.params, disposition: cd.value, dispParams: cd.params, transferEncoding: cte, children: [], size: body.length };
  if (depth > 40) { ctx.warnings.push('MIME nesting deeper than 40 levels at ' + path); return part; }
  if (part.contentType.startsWith('multipart/')) {
    const boundary = ct.params.boundary;
    if (!boundary) { ctx.warnings.push('multipart part ' + path + ' has no boundary'); part.preamble = body; return part; }
    const delim = '--' + boundary;
    const segs = [];
    let idx = body.indexOf(delim);
    if (idx < 0) {
      ctx.warnings.push('boundary of part ' + path + ' never appears; the body is parsed as one part so its content is not lost');
      part.children.push(parseEntity(body, path + '.1', depth + 1, ctx));
      part.recovered = true;
      return part;
    }
    part.preamble = body.slice(0, idx);
    // a damaged boundary line before the first good one hides a body part in
    // the preamble: recover it when the preamble carries MIME headers
    const pm = /(?:^|\n)(--[^\r\n]*)\r?\n((?:[A-Za-z0-9-]+:[^\r\n]*\r?\n)+)/.exec(part.preamble);
    if (pm && /(?:^|\n)Content-(?:Type|Transfer-Encoding|Disposition):/i.test(pm[2])) {
      const at = pm.index + (pm[0][0] === '\n' ? 1 : 0) + pm[1].length;
      const segStart = part.preamble.indexOf('\n', at) + 1;
      let seg = part.preamble.slice(segStart);
      seg = seg.replace(/\r?\n$/, '');
      ctx.warnings.push('malformed boundary line "' + pm[1].slice(0, 120) + '" in part ' + path + ' (expected "' + delim + '"); recovered the body part that follows it as ' + path + '.0');
      part.children.push(parseEntity(seg, path + '.0', depth + 1, { ...ctx, parentDigest: part.contentType === 'multipart/digest' }));
      part.preamble = part.preamble.slice(0, pm.index);
      part.recovered = true;
    }
    let closed = false;
    let guard = 0;
    while (idx >= 0 && guard++ < 10000) {
      let start = idx + delim.length;
      if (body.startsWith('--', start)) { closed = true; part.epilogue = body.slice(start + 2).replace(/^\r?\n/, ''); break; }
      start = body.indexOf('\n', start); if (start < 0) break; start++;
      let next = body.indexOf('\n' + delim, start - 1);
      while (next >= 0 && next + 1 + delim.length < body.length && !/[\r\n\- \t]/.test(body[next + 1 + delim.length]) && !body.startsWith('--', next + 1 + delim.length)) next = body.indexOf('\n' + delim, next + 1);
      const end = next < 0 ? body.length : (body[next - 1] === '\r' ? next - 1 : next);
      segs.push(body.slice(start, end));
      idx = next < 0 ? -1 : next + 1;
    }
    if (!closed) ctx.warnings.push('multipart ' + path + ' is not closed with the final boundary');
    segs.forEach((seg, i) => part.children.push(parseEntity(seg, path + '.' + (i + 1), depth + 1, { ...ctx, parentDigest: part.contentType === 'multipart/digest' })));
    return part;
  }
  part.raw = body;
  part.data = decodeBody(body, cte);
  if (part.contentType === 'message/rfc822' || part.contentType === 'message/global') {
    part.message = parseMessageString(latin1(part.data), path + '.msg', depth + 1, ctx);
  }
  if (part.contentType.startsWith('text/') && part.disposition !== 'attachment') {
    part.text = decodeCharset(part.data, ct.params.charset || 'us-ascii');
  }
  return part;
}

function parseMessageString(str, path, depth, ctx) {
  const root = parseEntity(str, path, depth, ctx);
  return { headers: root.headers, root };
}

function walkParts(part, fn, nested = '') {
  fn(part, nested);
  for (const c of part.children) walkParts(c, fn, nested);
  if (part.message) walkParts(part.message.root, fn, nested + (nested ? ' > ' : '') + 'attached message ' + part.path);
}

function partName(p) {
  return p.dispParams.filename || p.params.name || '';
}

function isAttachment(p) {
  if (p.contentType.startsWith('multipart/')) return false;
  if (p.disposition === 'attachment') return true;
  if (partName(p)) return true;
  if (p.contentType === 'message/rfc822') return true;
  if (!p.contentType.startsWith('text/') && p.contentType !== 'message/delivery-status') return true;
  return false;
}

// ===========================================================================
// URL / HTML analysis
// ===========================================================================
function decodeEntities(s) {
  return s.replace(/&#x([0-9a-f]+);?/gi, (_, h) => { try { return String.fromCodePoint(parseInt(h, 16)); } catch { return ''; } }).replace(/&#(\d+);?/g, (_, d) => { try { return String.fromCodePoint(+d); } catch { return ''; } })
    .replace(/&nbsp;/g, ' ').replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&quot;/g, '"').replace(/&apos;/g, "'").replace(/&amp;/g, '&');
}
function hostOf(u) {
  const m = /^[a-z][a-z0-9+.-]*:\/\/(?:[^@/?#]*@)?(\[[^\]]+\]|[^/:?#]+)/i.exec(String(u).trim());
  if (m) return m[1].toLowerCase();
  const w = /^(www\.[^/:?#\s]+)/i.exec(String(u).trim());
  return w ? w[1].toLowerCase() : '';
}

// defanged forms keep their brackets: hxxp://bad[.]example/x, evil(.)com, host[:]8080
const URL_RE = /\b(?:https?|hxxps?|ftp|file)(?:\[:\]|:)\/\/(?:\[\.\]|\(\.\)|\[:\]|\[dot\]|[^\s<>"'`)\]}])+|\bwww(?:\.|\[\.\])[a-z0-9-]+(?:(?:\.|\[\.\]|\(\.\))[a-z0-9-]+)+(?:\[\.\]|[^\s<>"'`)\]}])*/gi;

export function extractUrls(text) {
  const out = [];
  for (const m of String(text).matchAll(URL_RE)) out.push(trimEndSet(m[0], '.,;:!?'));
  return out;
}

/**
 * HTML smuggling: a script that assembles a file in the browser (Blob / data
 * URL / msSaveBlob / atob of a large string) and triggers a download. Returns
 * null or { evidence: [..], fileName, payloadChars }.
 */
export function detectSmuggling(html) {
  const scripts = [...html.matchAll(/<script\b[^>]*>([\s\S]*?)<\/script\s*>/gi)].map((m) => m[1]);
  const inline = [...html.matchAll(/\bon[a-z]+\s*=\s*("[^"]*"|'[^']*')/gi)].map((m) => m[1]);
  const code = scripts.concat(inline).join('\n');
  if (!code.trim()) return null;
  const ev = [];
  const build = [];
  if (/new\s+Blob\s*\(/i.test(code)) build.push('new Blob(...)');
  if (/new\s+File\s*\(\s*\[/i.test(code)) build.push('new File([...])');
  if (/URL\.createObjectURL\s*\(/i.test(code)) build.push('URL.createObjectURL');
  if (/["'`]data:[a-z]+\/[a-z0-9.+-]+;base64,/i.test(code)) build.push('data: URL built in script');
  if (/\bUint8Array\s*\(|\.charCodeAt\s*\(/i.test(code) && build.length) build.push('byte array conversion');
  const decode = [];
  const atobs = [...code.matchAll(/\batob\s*\(\s*(["'`])([A-Za-z0-9+\/=\s]*)\1/g)];
  let payloadChars = 0;
  for (const a of atobs) payloadChars = Math.max(payloadChars, a[2].replace(/\s+/g, '').length);
  if (atobs.length || /\batob\s*\(/.test(code)) decode.push('atob(' + (payloadChars ? payloadChars + ' base64 characters' : 'variable') + ')');
  const bigLit = (code.match(/["'`][A-Za-z0-9+\/=]{2000,}["'`]/g) || []).reduce((m, x) => Math.max(m, x.length - 2), 0);
  if (bigLit) { decode.push('base64-like string literal of ' + bigLit + ' characters'); payloadChars = Math.max(payloadChars, bigLit); }
  const trigger = [];
  if (/\.download\s*=|setAttribute\s*\(\s*["']download["']/i.test(code)) trigger.push('anchor download attribute');
  if (/\.click\s*\(\s*\)|dispatchEvent\s*\(\s*new\s+MouseEvent/i.test(code)) trigger.push('programmatic click');
  if (/msSaveOrOpenBlob|msSaveBlob/i.test(code)) trigger.push('navigator.msSaveBlob / msSaveOrOpenBlob');
  if (/(?:window\.)?location(?:\.href)?\s*=\s*(?:URL\.createObjectURL|["'`]data:)/i.test(code)) trigger.push('navigation to the assembled file');
  if (!build.length && !(decode.length && trigger.length)) return null;
  if (!trigger.length) return null;
  ev.push(...build, ...decode, ...trigger);
  const fn = /\.download\s*=\s*["'`]([^"'`]{1,200})["'`]|setAttribute\s*\(\s*["']download["']\s*,\s*["'`]([^"'`]{1,200})["'`]|msSave(?:OrOpen)?Blob\s*\([^,]+,\s*["'`]([^"'`]{1,200})["'`]/i.exec(code);
  return { evidence: ev, fileName: fn ? (fn[1] || fn[2] || fn[3]) : null, payloadChars };
}

export function analyzeHtml(html) {
  const res = { links: [], images: [], trackingPixels: [], hidden: [], forms: [], scripts: 0, iframes: [], metaRefresh: [], dataUris: 0, base: '', zeroWidth: 0, mismatches: [] };
  const attr = (tag, name) => { const m = new RegExp('\\b' + name + '\\s*=\\s*(?:"([^"]*)"|\'([^\']*)\'|([^\\s>]+))', 'i').exec(tag); return m ? decodeEntities(m[1] ?? m[2] ?? m[3] ?? '') : null; };
  for (const m of html.matchAll(/<a\b([^>]*)>([\s\S]*?)<\/a\s*>/gi)) {
    const href = attr(m[1], 'href');
    if (href === null) continue;
    const text = decodeEntities(m[2].replace(/<[^>]+>/g, ' ')).replace(/\s+/g, ' ').trim();
    const link = { href: href.trim(), text };
    res.links.push(link);
    const tHost = /(?:[a-z][a-z0-9+.-]*:\/\/|www\.)\S+|^[a-z0-9-]+(\.[a-z0-9-]+)+(\/\S*)?$/i.test(text) ? hostOf(/^[a-z][a-z0-9+.-]*:\/\//i.test(text) || /^www\./i.test(text) ? text : 'http://' + text) : '';
    const hHost = hostOf(href);
    if (tHost && hHost && registrable(tHost) !== registrable(hHost)) res.mismatches.push({ text, href, textHost: tHost, hrefHost: hHost });
  }
  for (const m of html.matchAll(/<img\b([^>]*)>/gi)) {
    const src = attr(m[1], 'src') || '';
    const w = attr(m[1], 'width'), h = attr(m[1], 'height');
    const st = (attr(m[1], 'style') || '').toLowerCase();
    res.images.push(src);
    const tiny = (w !== null && parseInt(w, 10) <= 1) || (h !== null && parseInt(h, 10) <= 1) || /width\s*:\s*[01]px|height\s*:\s*[01]px|display\s*:\s*none|visibility\s*:\s*hidden/.test(st);
    if (/^(https?:)?\/\//i.test(src) && tiny) res.trackingPixels.push(src);
  }
  for (const m of html.matchAll(/<([a-z0-9]+)\b([^>]*\bstyle\s*=\s*("[^"]*"|'[^']*')[^>]*)>([\s\S]{0,4000}?)<\/\1\s*>/gi)) {
    const st = m[3].toLowerCase();
    const reasons = [];
    if (/display\s*:\s*none/.test(st)) reasons.push('display:none');
    if (/visibility\s*:\s*hidden/.test(st)) reasons.push('visibility:hidden');
    if (/font-size\s*:\s*0(px|pt|em|%)?\s*(;|"|'|$)/.test(st)) reasons.push('font-size:0');
    if (/opacity\s*:\s*0(\.0+)?\s*(;|"|'|$)/.test(st)) reasons.push('opacity:0');
    if (/(^|[;\s"'])color\s*:\s*(#fff\b|#ffffff\b|white\b|rgb\(\s*255\s*,\s*255\s*,\s*255\s*\))/.test(st)) reasons.push('white text');
    if (/max-height\s*:\s*0|height\s*:\s*0(px)?\s*;[^"']*overflow\s*:\s*hidden/.test(st)) reasons.push('zero height');
    const text = decodeEntities(m[4].replace(/<[^>]+>/g, ' ')).replace(/\s+/g, ' ').trim();
    if (reasons.length && text) res.hidden.push({ reasons, text });
  }
  for (const m of html.matchAll(/<form\b([^>]*)>/gi)) res.forms.push(attr(m[1], 'action') || '(no action)');
  res.scripts = (html.match(/<script\b/gi) || []).length;
  res.smuggling = detectSmuggling(html);
  for (const m of html.matchAll(/<iframe\b([^>]*)>/gi)) res.iframes.push(attr(m[1], 'src') || '');
  for (const m of html.matchAll(/<meta\b([^>]*http-equiv\s*=\s*["']?refresh[^>]*)>/gi)) res.metaRefresh.push(attr(m[1], 'content') || '');
  res.dataUris = (html.match(/\bdata:[a-z]+\/[a-z0-9.+-]+;base64,/gi) || []).length;
  const b = /<base\b[^>]*href\s*=\s*["']?([^"'\s>]+)/i.exec(html); if (b) res.base = b[1];
  res.zeroWidth = (html.match(/[\u200b-\u200d\u2060\ufeff]|&#(8203|8204|8205|8288|65279);|&zwnj;|&zwj;/g) || []).length;
  return res;
}

// ===========================================================================
// message analysis
// ===========================================================================
export function parseEml(bytes) {
  const warnings = [];
  const str = latin1(bytes);
  const msg = parseMessageString(str, '1', 0, { warnings });
  const hs = msg.headers;
  const res = { headers: hs, warnings, received: [], auth: {}, addresses: {}, parts: [], attachments: [], urls: [], html: [], texts: [], findings: [] };
  // received chain (top = newest)
  res.received = hall(hs, 'Received').map((h) => parseReceived(h.decoded));
  const hops = res.received.slice().reverse();
  for (let i = 0; i < hops.length; i++) hops[i].delay = i > 0 && hops[i].time !== null && hops[i - 1].time !== null ? Math.round((hops[i].time - hops[i - 1].time) / 1000) : null;
  res.hops = hops;
  // authentication
  res.auth.results = hall(hs, 'Authentication-Results').map((h) => h.decoded).concat(hall(hs, 'ARC-Authentication-Results').map((h) => '(ARC) ' + h.decoded));
  res.auth.spf = hall(hs, 'Received-SPF').map((h) => h.decoded);
  res.auth.dkim = hall(hs, 'DKIM-Signature').map((h) => { const d = /\bd=([^;\s]+)/.exec(h.decoded), s = /\bs=([^;\s]+)/.exec(h.decoded); return { domain: d ? d[1].toLowerCase() : '', selector: s ? s[1] : '' }; });
  const verdict = (k) => { const all = res.auth.results.join(' ; '); const m = new RegExp('\\b' + k + '\\s*=\\s*([a-z]+)', 'i').exec(all); return m ? m[1].toLowerCase() : null; };
  res.auth.verdicts = { spf: verdict('spf') || (res.auth.spf[0] ? res.auth.spf[0].split(/\s/)[0].toLowerCase() : null), dkim: verdict('dkim'), dmarc: verdict('dmarc'), arc: verdict('arc') };
  // addresses
  for (const k of ['From', 'Sender', 'Reply-To', 'Return-Path', 'To', 'Cc', 'Bcc', 'Delivered-To', 'X-Original-To', 'Errors-To', 'Disposition-Notification-To']) {
    const v = hget(hs, k);
    if (v !== undefined) res.addresses[k] = parseAddresses(v);
  }
  // parts
  let attIdx = 0;
  walkParts(msg.root, (p, nested) => {
    res.parts.push(p);
    if (isAttachment(p) && p.contentType !== 'message/rfc822' || (p.contentType === 'message/rfc822' && (p.disposition === 'attachment' || partName(p)))) {
      const data = p.data || new Uint8Array(0);
      const name = partName(p);
      const magic = sniffMagic(data);
      const cls = classifyName(name);
      const att = { index: attIdx++, path: p.path, nested, name, declaredType: p.contentType, disposition: p.disposition || '', transferEncoding: p.transferEncoding, size: data.length, magic, flags: cls.flags.slice(), ext: cls.ext, data, ...hashes(data), rfc2231: !!(p.dispParams['filename (RFC 2231)'] || p.params['name (RFC 2231)']) };
      const declaredFamily = att.declaredType.split('/')[0];
      if (magic.kind === 'executable') att.flags.push('executable content');
      if (magic.kind === 'archive' && !att.flags.includes('archive')) att.flags.push('archive content');
      const typeMismatch = (magic.kind === 'executable' && !/x-msdownload|x-dosexec|octet-stream|x-executable|java/.test(att.declaredType)) || (declaredFamily === 'image' && magic.kind !== 'image' && magic.kind !== 'unknown') || (att.declaredType === 'application/pdf' && magic.label !== 'PDF document') || (declaredFamily === 'text' && ['executable', 'archive'].includes(magic.kind));
      if (typeMismatch) att.flags.push('declared type does not match content');
      if (magic.mime === 'application/ms-tnef' || /winmail\.dat$/i.test(name) || att.declaredType === 'application/ms-tnef') att.tnef = parseTnef(data);
      if (data.length >= 22 && data[0] === 0x50 && data[1] === 0x4b) { try { const z = parseZip(data); att.zip = { entries: z.entries.map((e) => ({ name: e.name, size: e.size, compressedSize: e.compressedSize, encrypted: e.encrypted, modified: e.modified })), warnings: z.warnings }; } catch (e) { att.zip = { entries: [], warnings: ['ZIP listing failed: ' + e.message] }; } }
      if (magic.label === 'HTML / XML text' || /\.(html?|svg|shtml|xhtml)$/i.test(name)) { try { att.htmlAnalysis = analyzeHtml(decodeCharset(data, p.params.charset || 'utf-8')); } catch { /* ignore */ } }
      res.attachments.push(att);
    }
    if (p.text !== undefined && !(p.disposition === 'attachment')) {
      if (p.contentType === 'text/html') { res.html.push({ path: p.path, html: p.text, analysis: analyzeHtml(p.text) }); }
      else { res.texts.push({ path: p.path, type: p.contentType, text: p.text }); const uu = uudecode(p.text); if (uu.data && uu.data.length) { const m2 = sniffMagic(uu.data); res.attachments.push({ index: attIdx++, path: p.path + ' (uuencoded)', nested, name: uu.name, declaredType: 'uuencoded block', disposition: 'inline', transferEncoding: 'uuencode', size: uu.data.length, magic: m2, flags: classifyName(uu.name).flags.concat(['uuencoded inside a text part']), data: uu.data, ...hashes(uu.data) }); } }
    }
  });
  // URLs
  const urlSet = new Map();
  const addUrl = (u, src) => { if (!urlSet.has(u)) urlSet.set(u, new Set()); urlSet.get(u).add(src); };
  for (const t of res.texts) for (const u of extractUrls(t.text)) addUrl(u, 'text ' + t.path);
  for (const h of res.html) {
    for (const l of h.analysis.links) if (/^(https?|ftp|file|mailto|javascript|data|hxxps?):/i.test(l.href) || /^www\./i.test(l.href)) addUrl(l.href, 'html link ' + h.path);
    for (const s of h.analysis.images) if (/^https?:/i.test(s)) addUrl(s, 'html image ' + h.path);
    for (const f of h.analysis.forms) if (/^https?:/i.test(f)) addUrl(f, 'html form ' + h.path);
    for (const u of extractUrls(h.html.replace(/<[^>]+>/g, ' '))) addUrl(decodeEntities(u), 'html text ' + h.path);
  }
  res.urls = [...urlSet.entries()].map(([url, s]) => ({ url, sources: [...s], host: hostOf(url) }));
  res.findings = emlFindings(res);
  return res;
}

function emlFindings(res) {
  const F = [];
  const from = (res.addresses.From || [])[0];
  const fromDom = from ? domainOf(from.address) : '';
  const rp = (res.addresses['Return-Path'] || [])[0];
  const rpDom = rp ? domainOf(rp.address) : '';
  const rt = res.addresses['Reply-To'] || [];
  if (from && rpDom && fromDom && registrable(rpDom) !== registrable(fromDom)) F.push({ severity: 'medium', message: 'From domain (' + fromDom + ') differs from Return-Path domain (' + rpDom + ')' });
  for (const r of rt) { const d = domainOf(r.address); if (fromDom && d && registrable(d) !== registrable(fromDom)) F.push({ severity: 'high', message: 'Reply-To (' + r.address + ') points to a different domain than From (' + fromDom + ')' }); }
  if (from && from.name) {
    const m = /[a-z0-9._%+-]+@([a-z0-9.-]+\.[a-z]{2,})/i.exec(from.name);
    if (m && registrable(m[1].toLowerCase()) !== registrable(fromDom)) F.push({ severity: 'high', message: 'display name contains a different address: "' + from.name + '" <' + from.address + '>' });
    const nameDom = /\b([a-z0-9-]+\.(?:com|net|org|pl|de|eu|io|co|gov|uk))\b/i.exec(from.name);
    if (!m && nameDom && fromDom && registrable(nameDom[1].toLowerCase()) !== registrable(fromDom)) F.push({ severity: 'medium', message: 'display name mentions domain ' + nameDom[1] + ' but the address is at ' + fromDom });
  }
  // lookalikes
  const domains = new Set();
  for (const list of Object.values(res.addresses)) for (const a of list) { const d = domainOf(a.address); if (d) domains.add(d); }
  for (const d of res.auth.dkim) if (d.domain) domains.add(d.domain);
  for (const u of res.urls) if (u.host) domains.add(u.host.replace(/^www\./, ''));
  const doms = [...domains];
  for (const d of doms) {
    const dec = punyDecodeDomain(d);
    if (/[^\x00-\x7f]/.test(d) || dec !== d) F.push({ severity: 'medium', message: 'internationalised domain ' + d + (dec !== d ? ' (' + dec + ')' : '') + ' - check for confusable characters' });
  }
  for (let i = 0; i < doms.length; i++) for (let j = i + 1; j < doms.length; j++) {
    const a = registrable(doms[i]), b = registrable(doms[j]);
    if (a !== b && domainSkeleton(a) === domainSkeleton(b)) F.push({ severity: 'high', message: 'lookalike domains: ' + doms[i] + ' vs ' + doms[j] });
  }
  const v = res.auth.verdicts;
  for (const k of ['spf', 'dkim', 'dmarc']) if (v[k] && /fail|softfail|permerror|none/.test(v[k])) F.push({ severity: v[k] === 'none' ? 'low' : 'medium', message: k.toUpperCase() + ' result: ' + v[k] });
  // received anomalies
  for (const h of res.hops) if (h.delay !== null && h.delay < -300) F.push({ severity: 'low', message: 'Received hop by ' + h.by + ' is dated ' + (-h.delay) + ' s before the previous hop (clock skew or forged header)' });
  // attachments
  for (const a of res.attachments) {
    const label = (a.name || '(unnamed)') + ' [' + a.declaredType + ', ' + a.magic.label + ']';
    const isHtml = a.magic.label === 'HTML / XML text' || /\.(html?|svg|shtml|xhtml)$/i.test(a.name);
    if (a.flags.includes('executable') || a.flags.includes('executable content')) F.push({ severity: 'critical', message: 'executable attachment: ' + label });
    else if (a.flags.includes('script') && !isHtml) F.push({ severity: 'high', message: 'script / shortcut attachment: ' + label });
    if (a.flags.includes('double extension')) F.push({ severity: 'high', message: 'double extension: ' + a.name });
    if (a.flags.includes('bidirectional control character in name')) F.push({ severity: 'high', message: 'attachment name contains a bidirectional override: ' + printable(a.name) });
    if (a.flags.includes('declared type does not match content')) F.push({ severity: 'medium', message: 'declared type ' + a.declaredType + ' does not match content (' + a.magic.label + '): ' + (a.name || a.path) });
    if (a.flags.includes('archive') || a.flags.includes('archive content')) F.push({ severity: 'medium', message: 'archive / disk image attachment: ' + label });
    if (a.flags.includes('macro-enabled document')) F.push({ severity: 'high', message: 'macro-enabled Office document: ' + a.name });
    if (a.magic.label.startsWith('OLE2') || /\.(doc|xls|ppt|rtf|one)$/i.test(a.name)) F.push({ severity: 'medium', message: 'legacy Office / RTF / OneNote attachment: ' + label });
    if (isHtml) {
      const sm = a.htmlAnalysis && a.htmlAnalysis.smuggling;
      const extra = sm ? '; HTML smuggling: script assembles a file in the browser' + (sm.fileName ? ' saved as "' + sm.fileName + '"' : '') + ' (evidence: ' + sm.evidence.join(', ') + ')'
        : a.htmlAnalysis && a.htmlAnalysis.scripts ? '; contains ' + a.htmlAnalysis.scripts + ' script element(s)' : '';
      F.push({ severity: 'high', message: 'HTML / SVG attachment (credential phishing or smuggling): ' + label + extra });
    }
    if (a.zip) {
      const risky = a.zip.entries.filter((e) => /\.(exe|scr|com|pif|dll|cpl|msi|bat|cmd|js|jse|vbs|vbe|wsf|hta|ps1|lnk|iso|img|vhdx?|jar|one|docm|xlsm)$/i.test(e.name) || /\.[a-z0-9]{2,4}\.(exe|scr|lnk|js|vbs)$/i.test(e.name));
      if (risky.length) F.push({ severity: 'high', message: 'archive ' + (a.name || a.path) + ' contains executable / script / container member(s): ' + risky.map((e) => e.name + (e.encrypted ? ' (encrypted)' : '')).join(', ') });
      if (a.zip.entries.some((e) => e.encrypted)) F.push({ severity: 'medium', message: 'archive ' + (a.name || a.path) + ' has password-protected members (content hidden from scanners)' });
    }
    if (a.tnef && a.tnef.attachments.length) F.push({ severity: 'info', message: 'TNEF container with ' + a.tnef.attachments.length + ' attachment(s): ' + a.tnef.attachments.map((x) => x.name).join(', ') });
  }
  for (const h of res.html) {
    const an = h.analysis;
    for (const mm of an.mismatches) F.push({ severity: 'high', message: 'link text shows ' + mm.textHost + ' but points to ' + mm.hrefHost + ' (' + mm.href + ')' });
    if (an.hidden.length) F.push({ severity: 'medium', message: an.hidden.length + ' hidden text block(s) in HTML (' + [...new Set(an.hidden.flatMap((x) => x.reasons))].join(', ') + ')' });
    if (an.trackingPixels.length) F.push({ severity: 'low', message: 'tracking pixel(s): ' + an.trackingPixels.join(', ') });
    if (an.forms.length) F.push({ severity: 'high', message: 'HTML form(s) inside the message: ' + an.forms.join(', ') });
    if (an.smuggling) F.push({ severity: 'high', message: 'HTML smuggling: script assembles a file in the browser' + (an.smuggling.fileName ? ' and saves it as "' + an.smuggling.fileName + '"' : '') + ' (evidence: ' + an.smuggling.evidence.join(', ') + ') in part ' + h.path });
    else if (an.scripts) F.push({ severity: 'high', message: an.scripts + ' <script> element(s) in HTML body (part ' + h.path + ')' });
    if (an.iframes.length) F.push({ severity: 'medium', message: 'iframe(s): ' + an.iframes.join(', ') });
    if (an.metaRefresh.length) F.push({ severity: 'medium', message: 'meta refresh: ' + an.metaRefresh.join(', ') });
    if (an.zeroWidth > 3) F.push({ severity: 'low', message: an.zeroWidth + ' zero-width characters in HTML (filter evasion)' });
    if (an.dataUris) F.push({ severity: 'low', message: an.dataUris + ' base64 data URI(s) in HTML' });
  }
  for (const u of res.urls) {
    if (/^https?:\/\/(\d{1,3}\.){3}\d{1,3}/i.test(u.url)) F.push({ severity: 'medium', message: 'URL with a bare IP address: ' + u.url });
    if (/^hxxp/i.test(u.url)) F.push({ severity: 'info', message: 'defanged URL: ' + u.url });
    if (/@/.test(u.url.replace(/^[a-z]+:\/\//i, '').split('/')[0])) F.push({ severity: 'high', message: 'URL with credentials / @ obfuscation: ' + u.url });
  }
  return F;
}

// ===========================================================================
// TNEF (winmail.dat)
// ===========================================================================
const TNEF_ATTRS = { 0x00069002: 'attAttachRenddata', 0x00018010: 'attAttachTitle', 0x0006800F: 'attAttachData', 0x00069005: 'attAttachment', 0x00038013: 'attAttachModifyDate', 0x00038012: 'attAttachCreateDate', 0x00069003: 'attMsgProps', 0x00018004: 'attSubject', 0x00078008: 'attMessageClass', 0x00068011: 'attAttachMetaFile', 0x00069004: 'attRecipTable', 0x0001800D: 'attBody', 0x00010000: 'attFrom' };

function readMapiProps(d, warnings) {
  const props = [];
  const n = u32le(d, 0);
  let p = 4;
  if (n > 100000) { warnings.push('TNEF MAPI property count ' + n + ' is absurd'); return props; }
  const pad4 = (x) => (x + 3) & ~3;
  for (let i = 0; i < n && p + 4 <= d.length; i++) {
    let type = u16le(d, p); const id = u16le(d, p + 2); p += 4;
    let name = null;
    if (id >= 0x8000) { p += 16; const kind = u32le(d, p); p += 4; if (kind === 0) { name = 'id ' + u32le(d, p); p += 4; } else { const len = u32le(d, p); p += 4; name = utf16le(d, p, p + len, true); p = pad4(p + len); } }
    const multi = !!(type & 0x1000); type &= 0x0fff;
    let count = 1;
    if (multi || [0x1e, 0x1f, 0x102, 0x0d].includes(type)) { count = u32le(d, p); p += 4; }
    if (count > 100000) { warnings.push('TNEF property value count is absurd'); break; }
    const vals = [];
    for (let k = 0; k < count && p <= d.length; k++) {
      if ([0x1e, 0x1f, 0x102, 0x0d].includes(type)) { const len = u32le(d, p); p += 4; const v = d.subarray(p, Math.min(d.length, p + len)); p = pad4(p + len); vals.push(type === 0x1f ? utf16le(v, 0, v.length, true) : type === 0x1e ? trimEndNul(latin1(v)) : v); }
      else if ([0x14, 0x40, 0x05, 0x06, 0x07].includes(type)) { vals.push(type === 0x40 ? filetime(d, p) : u32le(d, p) + u32le(d, p + 4) * 4294967296); p += 8; }
      else if (type === 0x48) { vals.push('guid'); p += 16; }
      else { vals.push(u32le(d, p)); p += 4; }
    }
    props.push({ id, type, name, value: vals.length === 1 ? vals[0] : vals });
  }
  return props;
}

export function parseTnef(d) {
  const res = { ok: false, attachments: [], message: {}, warnings: [] };
  if (u32le(d, 0) !== 0x223e9f78) { res.error = 'not a TNEF stream (bad signature)'; return res; }
  res.key = u16le(d, 4);
  let p = 6, cur = null, guard = 0;
  while (p + 9 <= d.length && guard++ < 100000) {
    const level = d[p], id = u32le(d, p + 1), len = u32le(d, p + 5);
    const data = d.subarray(p + 9, Math.min(d.length, p + 9 + len));
    if (p + 9 + len > d.length) res.warnings.push('TNEF attribute 0x' + id.toString(16) + ' runs past the end');
    p += 9 + len + 2;
    if (level === 2) {
      if (id === 0x00069002) { cur = { name: '', data: new Uint8Array(0), props: [] }; res.attachments.push(cur); continue; }
      if (!cur) { cur = { name: '', data: new Uint8Array(0), props: [] }; res.attachments.push(cur); }
      if (id === 0x00018010) cur.name = cur.name || trimEndNul(latin1(data));
      else if (id === 0x0006800F) cur.data = data;
      else if (id === 0x00069005) {
        cur.props = readMapiProps(data, res.warnings);
        const ln = cur.props.find((x) => x.id === 0x3707); if (ln && typeof ln.value === 'string') cur.name = ln.value;
        const mt = cur.props.find((x) => x.id === 0x370e); if (mt) cur.mime = mt.value;
        const ad = cur.props.find((x) => x.id === 0x3701 && x.value instanceof Uint8Array); if (ad && !cur.data.length) cur.data = ad.value;
      }
    } else if (level === 1) {
      const nm = TNEF_ATTRS[id] || '0x' + id.toString(16);
      if (id === 0x00018004) res.message.subject = trimEndNul(latin1(data));
      else if (id === 0x00078008) res.message.messageClass = trimEndNul(latin1(data));
      else if (id === 0x0001800D) res.message.body = latin1(data);
      else if (id === 0x00069003) {
        const props = readMapiProps(data, res.warnings);
        const body = props.find((x) => x.id === 0x1000); if (body) res.message.body = body.value;
        const html = props.find((x) => x.id === 0x1013); if (html) res.message.html = html.value instanceof Uint8Array ? utf8(html.value) : html.value;
        const rtf = props.find((x) => x.id === 0x1009); if (rtf && rtf.value instanceof Uint8Array) { const r = decompressRtf(rtf.value); res.message.rtf = r.text; }
        res.message.props = props.length;
      } else res.message[nm] = data.length + ' bytes';
    }
  }
  for (const a of res.attachments) { a.size = a.data.length; a.magic = sniffMagic(a.data); Object.assign(a, hashes(a.data)); a.flags = classifyName(a.name).flags; }
  res.ok = true;
  return res;
}

// ===========================================================================
// Compressed RTF (MS-OXRTFCP)
// ===========================================================================
const RTF_PREBUF = '{\\rtf1\\ansi\\mac\\deff0\\deftab720{\\fonttbl;}{\\f0\\fnil \\froman \\fswiss \\fmodern \\fscript \\fdecor MS Sans SerifSymbolArialTimes New RomanCourier{\\colortbl\\red0\\green0\\blue0\r\n\\par \\pard\\plain\\f0\\fs20\\b\\i\\u\\tab\\tx';

export function decompressRtf(d) {
  if (d.length < 16) return { error: 'compressed RTF header too short', text: '' };
  const compSize = u32le(d, 0), rawSize = u32le(d, 4), magic = u32le(d, 8);
  if (magic === 0x414c454d) return { text: latin1(d, 16, 16 + rawSize), compressed: false };
  if (magic !== 0x75465a4c) return { error: 'unknown compressed RTF type 0x' + magic.toString(16), text: '' };
  const dict = new Uint8Array(4096);
  for (let i = 0; i < RTF_PREBUF.length; i++) dict[i] = RTF_PREBUF.charCodeAt(i);
  let wp = RTF_PREBUF.length;
  const out = [];
  let p = 16;
  const end = Math.min(d.length, 4 + compSize);
  outer: while (p < end) {
    const ctrl = d[p++];
    for (let bit = 0; bit < 8; bit++) {
      if (p >= end) break outer;
      if (ctrl & (1 << bit)) {
        const word = (d[p] << 8) | d[p + 1]; p += 2;
        const off = word >> 4, len = (word & 15) + 2;
        if (off === wp) break outer;
        for (let k = 0; k < len; k++) { const c = dict[(off + k) & 4095]; out.push(c); dict[wp] = c; wp = (wp + 1) & 4095; }
      } else { const c = d[p++]; out.push(c); dict[wp] = c; wp = (wp + 1) & 4095; }
      if (out.length > rawSize + 16 && rawSize) break outer;
    }
  }
  return { text: latin1(Uint8Array.from(out)), compressed: true, rawSize };
}

/** Pull encapsulated HTML out of an RTF body produced from HTML (\\fromhtml1, MS-OXRTFEX). */
export function rtfEncapsulatedHtml(rtf) {
  if (!/\\fromhtml1/.test(rtf)) return null;
  const IGNORE = new Set(['fonttbl', 'colortbl', 'stylesheet', 'info', 'pict', 'object', 'header', 'footer', 'listtable', 'listoverridetable', 'generator', 'mmathPr', 'xmlnstbl', 'rsidtbl']);
  let out = '';
  const stack = [];
  let st = { skip: false, html: false, star: false };
  let htmlrtf = false;
  let i = 0;
  const emit = (t) => { if (st.skip) return; if (st.html || !htmlrtf) out += t; };
  while (i < rtf.length) {
    const c = rtf[i];
    if (c === '{') { stack.push(st); st = { ...st, star: false, first: true }; i++; continue; }
    if (c === '}') { st = stack.pop() || { skip: false, html: false }; i++; continue; }
    if (c === '\\') {
      const n = rtf[i + 1];
      if (n === "'") { emit(String.fromCharCode(parseInt(rtf.substr(i + 2, 2), 16) || 0)); i += 4; st.first = false; continue; }
      if (n === '{' || n === '}' || n === '\\') { emit(n); i += 2; st.first = false; continue; }
      if (n === '*') { st.star = true; i += 2; continue; }
      if (n === '~') { emit('\u00a0'); i += 2; continue; }
      if (n === '\r' || n === '\n') { emit('\n'); i += 2; continue; }
      const m = /^([a-zA-Z]+)(-?\d+)? ?/.exec(rtf.slice(i + 1, i + 40));
      if (!m) { i += 2; continue; }
      const w = m[1], arg = m[2];
      i += 1 + m[0].length;
      if (w === 'htmltag' || w === 'mhtmltag') { if (st.first || st.star) { st.html = true; st.skip = false; } st.first = false; continue; }
      if (st.star && st.first && !st.html) { st.skip = true; }
      if (IGNORE.has(w)) st.skip = true;
      st.first = false;
      if (w === 'htmlrtf') { htmlrtf = arg !== '0'; continue; }
      if (w === 'par' || w === 'line') { emit('\n'); continue; }
      if (w === 'tab') { emit('\t'); continue; }
      if (w === 'u' && arg) { let cp = parseInt(arg, 10); if (cp < 0) cp += 65536; emit(String.fromCharCode(cp)); if (rtf[i] === '?') i++; continue; }
      continue;
    }
    if (c === '\r' || c === '\n') { i++; continue; }
    st.first = false;
    let j = i;
    while (j < rtf.length && !'{}\\\r\n'.includes(rtf[j])) j++;
    emit(rtf.slice(i, j));
    i = j;
  }
  return out;
}

// ===========================================================================
// Outlook .msg
// ===========================================================================
const MSG_PROPS = {
  0x001a: 'Message class', 0x0037: 'Subject', 0x003d: 'Subject prefix', 0x0070: 'Conversation topic', 0x0c1a: 'Sender name', 0x0c1f: 'Sender address', 0x5d01: 'Sender SMTP address', 0x0042: 'Sent representing name',
  0x0065: 'Sent representing address', 0x5d02: 'Sent representing SMTP', 0x0e04: 'Display To', 0x0e03: 'Display Cc', 0x0e02: 'Display Bcc', 0x007d: 'Transport headers', 0x1000: 'Body', 0x1013: 'HTML body', 0x1009: 'RTF compressed',
  0x1035: 'Internet message ID', 0x0039: 'Client submit time', 0x0e06: 'Message delivery time', 0x3007: 'Creation time', 0x3008: 'Last modification time', 0x0e07: 'Message flags', 0x0e17: 'Message status', 0x0017: 'Importance', 0x0036: 'Sensitivity',
  0x0c1e: 'Sender address type', 0x0064: 'Sent representing address type', 0x3fde: 'Internet code page', 0x0e1f: 'RTF in sync', 0x1042: 'In-Reply-To', 0x1039: 'References', 0x0075: 'Received by address', 0x0040: 'Received by name', 0x0076: 'Received by SMTP',
};

function msgStreamValue(cfb, entry, type) {
  const d = readStream(cfb, entry) || new Uint8Array(0);
  if (type === 0x001f) return trimEndNul(utf16le(d, 0, d.length));
  if (type === 0x001e) return trimEndNul(latin1(d));
  return d;
}

function readFixedProps(cfb, storage, headerSize) {
  const out = {};
  const kids = childrenOf(cfb, storage);
  const ps = kids.find((e) => e.name === '__properties_version1.0');
  if (!ps) return out;
  const d = readStream(cfb, ps) || new Uint8Array(0);
  for (let p = headerSize; p + 16 <= d.length; p += 16) {
    const type = u16le(d, p), id = u16le(d, p + 2);
    if (type === 0x0040) out[id] = filetime(d, p + 8);
    else if (type === 0x0003 || type === 0x000b || type === 0x0002) out[id] = u32le(d, p + 8);
    else if (type === 0x0014) out[id] = u32le(d, p + 8) + u32le(d, p + 12) * 4294967296;
  }
  return out;
}

function readMsgStorage(cfb, storage, depth, warnings, headerSize) {
  const kids = childrenOf(cfb, storage);
  const props = {};
  const msg = { props, recipients: [], attachments: [], fixed: readFixedProps(cfb, storage, headerSize) };
  for (const e of kids) {
    const m = /^__substg1\.0_([0-9A-Fa-f]{4})([0-9A-Fa-f]{4})$/.exec(e.name);
    if (!m || e.typeCode !== 2) continue;
    const id = parseInt(m[1], 16), type = parseInt(m[2], 16);
    if (type === 0x101f || type === 0x101e || type === 0x1102) continue;
    props[id] = msgStreamValue(cfb, e, type);
  }
  for (const e of kids) {
    if (e.typeCode !== 1) continue;
    if (/^__recip_version1\.0_/i.test(e.name)) {
      const r = readMsgStorage(cfb, e, depth + 1, warnings, 8);
      const rtype = r.fixed[0x0c15];
      msg.recipients.push({ name: r.props[0x3001] || '', address: r.props[0x39fe] || r.props[0x3003] || '', addressType: r.props[0x3002] || '', type: rtype === 1 ? 'To' : rtype === 2 ? 'Cc' : rtype === 3 ? 'Bcc' : String(rtype ?? '') });
    } else if (/^__attach_version1\.0_/i.test(e.name)) {
      const a = readMsgStorage(cfb, e, depth + 1, warnings, 8);
      const att = { storage: e.name, name: a.props[0x3707] || a.props[0x3704] || a.props[0x3001] || '', mime: a.props[0x370e] || '', contentId: a.props[0x3712] || '', method: a.fixed[0x3705], data: a.props[0x3701] instanceof Uint8Array ? a.props[0x3701] : new Uint8Array(0) };
      const nested = childrenOf(cfb, e).find((x) => x.typeCode === 1 && /^__substg1\.0_3701000D$/i.test(x.name));
      if (nested) {
        if (depth > 10) warnings.push('embedded messages nested deeper than 10 levels');
        else att.message = readMsgStorage(cfb, nested, depth + 1, warnings, 24);
      }
      msg.attachments.push(att);
    }
  }
  return msg;
}

export function parseMsg(bytes) {
  const cfb = parseCFB(bytes);
  if (!cfb.ok) return { error: cfb.error || 'not a compound file' };
  const warnings = cfb.warnings.slice();
  const root = readMsgStorage(cfb, cfb.root, 0, warnings, 32);
  if (!Object.keys(root.props).length) warnings.push('no MAPI property streams found: this compound file may not be an Outlook message');
  const decorate = (m) => {
    m.subject = m.props[0x0037] || '';
    m.messageClass = m.props[0x001a] || '';
    m.headers = typeof m.props[0x007d] === 'string' ? parseHeaders(m.props[0x007d]) : [];
    m.body = typeof m.props[0x1000] === 'string' ? m.props[0x1000] : '';
    const h = m.props[0x1013];
    const cp = m.fixed[0x3fde];
    m.html = h instanceof Uint8Array ? (cp && cp !== 65001 ? decodeCharset(h, 'windows-' + cp) : utf8(h)) : (h || '');
    if (m.props[0x1009] instanceof Uint8Array) { const r = decompressRtf(m.props[0x1009]); m.rtf = r.text; m.rtfError = r.error; m.rtfHtml = r.text ? rtfEncapsulatedHtml(r.text) : null; }
    for (const a of m.attachments) {
      a.size = a.data.length; a.magic = sniffMagic(a.data); Object.assign(a, hashes(a.data)); a.flags = classifyName(a.name).flags;
      if (a.magic.kind === 'executable') a.flags.push('executable content');
      if (a.magic.mime === 'application/ms-tnef' || /winmail\.dat$/i.test(a.name)) a.tnef = parseTnef(a.data);
      if (a.message) decorate(a.message);
    }
    return m;
  };
  decorate(root);
  root.warnings = warnings;
  // findings: reuse the email checks via a synthetic view
  const html = root.html || root.rtfHtml || '';
  const view = {
    addresses: {}, auth: { dkim: [], verdicts: {}, results: [], spf: [] }, hops: [], urls: [], html: html ? [{ path: 'html', html, analysis: analyzeHtml(html) }] : [],
    attachments: [],
  };
  if (root.headers.length) {
    for (const k of ['From', 'Reply-To', 'Return-Path']) { const v = hget(root.headers, k); if (v) view.addresses[k] = parseAddresses(v); }
    view.auth.results = hall(root.headers, 'Authentication-Results').map((x) => x.decoded);
    const verdict = (k) => { const m = new RegExp('\\b' + k + '\\s*=\\s*([a-z]+)', 'i').exec(view.auth.results.join(' ; ')); return m ? m[1].toLowerCase() : null; };
    view.auth.verdicts = { spf: verdict('spf'), dkim: verdict('dkim'), dmarc: verdict('dmarc') };
  } else {
    const addr = root.props[0x5d01] || root.props[0x0c1f] || '';
    if (addr) view.addresses.From = [{ name: root.props[0x0c1a] || '', address: addr }];
  }
  const urlSet = new Set();
  for (const u of extractUrls(root.body)) urlSet.add(u);
  if (view.html[0]) for (const l of view.html[0].analysis.links) if (/^(https?|ftp|file|javascript|data):/i.test(l.href)) urlSet.add(l.href);
  view.urls = [...urlSet].map((url) => ({ url, host: hostOf(url), sources: [] }));
  root.urls = view.urls;
  let idx = 0;
  const flat = (m, nested) => { for (const a of m.attachments) { a.index = idx++; a.nested = nested; view.attachments.push({ ...a, declaredType: a.mime || '(none)' }); if (a.message) flat(a.message, (nested ? nested + ' > ' : '') + 'embedded message ' + (a.name || a.storage)); } };
  flat(root, '');
  root.flatAttachments = view.attachments;
  root.findings = emlFindings(view);
  return root;
}

// ===========================================================================
// reports
// ===========================================================================
function fmtDelay(s) { if (s === null || s === undefined) return ''; const a = Math.abs(s); const t = a >= 3600 ? (a / 3600).toFixed(1) + ' h' : a >= 60 ? (a / 60).toFixed(1) + ' min' : a + ' s'; return (s < 0 ? '-' : '+') + t; }

function pushAttachment(L, a) {
  L.push('  [' + a.index + '] ' + (a.name ? printable(a.name) : '(unnamed)') + (a.nested ? '   (inside ' + a.nested + ')' : ''));
  L.push('      declared: ' + a.declaredType + (a.disposition ? '; ' + a.disposition : '') + (a.transferEncoding ? '; ' + a.transferEncoding : '') + (a.rfc2231 ? '; name in RFC 2231 form' : '') + '   detected: ' + a.magic.label);
  L.push('      size: ' + a.size);
  L.push('      md5: ' + a.md5 + '   sha1: ' + a.sha1);
  L.push('      sha256: ' + a.sha256);
  if (a.flags && a.flags.length) L.push('      flags: ' + a.flags.join(', '));
  if (a.zip) {
    L.push('      ZIP members (' + a.zip.entries.length + '):');
    for (const z of a.zip.entries) L.push('        ' + printable(z.name) + '  ' + z.size + ' bytes' + (z.compressedSize !== z.size ? ' (' + z.compressedSize + ' compressed)' : '') + (z.encrypted ? '  encrypted' : '') + (z.modified ? '  ' + z.modified : ''));
    for (const w of a.zip.warnings) L.push('        note: ' + w);
  }
  if (a.htmlAnalysis && a.htmlAnalysis.smuggling) L.push('      HTML smuggling evidence: ' + a.htmlAnalysis.smuggling.evidence.join(', ') + (a.htmlAnalysis.smuggling.fileName ? '; file name "' + a.htmlAnalysis.smuggling.fileName + '"' : ''));
  if (a.tnef) {
    if (a.tnef.error) L.push('      TNEF: ' + a.tnef.error);
    else for (const t of a.tnef.attachments) L.push('      TNEF entry: ' + printable(t.name || '(unnamed)') + '  ' + t.size + ' bytes  ' + t.magic.label + '  sha256 ' + t.sha256 + (t.flags.length ? '  [' + t.flags.join(', ') + ']' : ''));
  }
}

function isEmailLike(bytes) {
  const head = latin1(bytes, 0, Math.min(bytes.length, 4096));
  return /^[\x21-\x39\x3b-\x7e]+:/m.test(head);
}

export function emlParse(input) {
  return safeReport(() => {
    const r = inputBytes(input); if (r.error) return r.error;
    if (r.bytes[0] === 0xd0 && r.bytes[1] === 0xcf) return msgParse(input);
    if (!isEmailLike(r.bytes)) return 'Error: input does not look like an RFC 5322 message (no header lines).';
    const e = parseEml(r.bytes);
    const L = [];
    title(L, 'Email Message (RFC 5322 / MIME)');
    for (const k of ['Subject', 'From', 'Sender', 'Reply-To', 'Return-Path', 'To', 'Cc', 'Date', 'Message-ID', 'X-Mailer', 'User-Agent', 'X-Originating-IP']) { const v = hget(e.headers, k); if (v !== undefined) kv(L, k, printable(v)); }
    pushFindings(L, e.findings);
    pushWarnings(L, e.warnings);
    for (const h of e.html) if (h.analysis.smuggling) { section(L, 'HTML smuggling (part ' + h.path + ')'); L.push('  script assembles a file in the browser' + (h.analysis.smuggling.fileName ? ' and saves it as "' + h.analysis.smuggling.fileName + '"' : '')); for (const x of h.analysis.smuggling.evidence) L.push('  - ' + x); }
    section(L, 'Authentication');
    kv(L, '  SPF', e.auth.verdicts.spf || '(not recorded)'); kv(L, '  DKIM', e.auth.verdicts.dkim || '(not recorded)'); kv(L, '  DMARC', e.auth.verdicts.dmarc || '(not recorded)');
    if (e.auth.verdicts.arc) kv(L, '  ARC', e.auth.verdicts.arc);
    for (const d of e.auth.dkim) L.push('  DKIM signature: d=' + d.domain + ' s=' + d.selector);
    for (const a of e.auth.results) L.push('  Authentication-Results: ' + printable(a));
    for (const s of e.auth.spf) L.push('  Received-SPF: ' + printable(s));
    section(L, 'Received chain (' + e.hops.length + ' hops, oldest first)');
    e.hops.forEach((h, i) => {
      L.push('  ' + (i + 1) + '. from ' + (h.from || '?') + (h.fromDetail ? ' (' + h.fromDetail + ')' : '') + (h.ip ? ' [' + h.ip + ']' : ''));
      L.push('     by ' + (h.by || '?') + (h.with ? ' with ' + h.with : '') + (h.id ? ' id ' + h.id : '') + (h.for ? ' for ' + h.for : ''));
      L.push('     date ' + (h.date || '?') + (h.delay !== null && h.delay !== undefined ? '   delay ' + fmtDelay(h.delay) : ''));
    });
    section(L, 'MIME structure');
    const tree = (p, indent) => {
      const nm = partName(p);
      L.push(indent + p.path + '  ' + p.contentType + (p.params.charset ? '; charset=' + p.params.charset : '') + (p.transferEncoding && !p.contentType.startsWith('multipart') ? '  [' + p.transferEncoding + ']' : '') + (p.disposition ? '  ' + p.disposition : '') + (nm ? '  "' + printable(nm) + '"' : '') + (p.data ? '  ' + p.data.length + ' bytes' : ''));
      for (const c of p.children) tree(c, indent + '  ');
      if (p.message) { L.push(indent + '  (attached message: ' + printable(hget(p.message.headers, 'Subject') || '') + ')'); tree(p.message.root, indent + '    '); }
    };
    tree(e.parts[0], '  ');
    section(L, 'Attachments (' + e.attachments.length + ')');
    if (!e.attachments.length) L.push('  (none)');
    for (const a of e.attachments) pushAttachment(L, a);
    section(L, 'URLs (' + e.urls.length + ')');
    for (const u of e.urls) L.push('  ' + printable(u.url) + '   [' + u.sources.join(', ') + ']');
    for (const h of e.html) {
      const an = h.analysis;
      if (an.mismatches.length) { section(L, 'Link text vs target mismatches (part ' + h.path + ')'); for (const m of an.mismatches) L.push('  text "' + printable(m.text) + '" -> ' + printable(m.href)); }
      if (an.hidden.length) { section(L, 'Hidden text (part ' + h.path + ')'); for (const x of an.hidden) L.push('  [' + x.reasons.join(', ') + '] ' + printable(x.text)); }
      if (an.trackingPixels.length) { section(L, 'Tracking pixels (part ' + h.path + ')'); for (const x of an.trackingPixels) L.push('  ' + x); }
    }
    section(L, 'Bodies');
    for (const t of e.texts) { L.push('--- ' + t.path + ' ' + t.type + ' (' + t.text.length + ' chars) ---'); L.push(t.text); }
    for (const h of e.html) { L.push('--- ' + h.path + ' text/html (' + h.html.length + ' chars) ---'); L.push(h.html); }
    section(L, 'All headers (' + e.headers.length + ')');
    for (const h of e.headers) L.push(h.name + ': ' + printable(h.decoded));
    return L.join('\n');
  });
}

export function emlAttachments(input, emlAttachment) {
  return safeReport(() => {
    const r = inputBytes(input); if (r.error) return r.error;
    const want = String(emlAttachment == null ? '' : emlAttachment).trim();
    let atts, label;
    if (u32le(r.bytes, 0) === 0x223e9f78) {
      const t = parseTnef(r.bytes);
      atts = t.attachments.map((a, i) => ({ ...a, index: i, declaredType: a.mime || '(TNEF)', disposition: '', transferEncoding: '' }));
      label = 'TNEF (winmail.dat) Attachments';
    } else if (r.bytes[0] === 0xd0 && r.bytes[1] === 0xcf) {
      const m = parseMsg(r.bytes); if (m.error) return 'Error: ' + m.error;
      atts = m.flatAttachments; label = 'Outlook Message Attachments';
    } else {
      if (!isEmailLike(r.bytes)) return 'Error: input does not look like an email message.';
      atts = parseEml(r.bytes).attachments; label = 'Email Attachments';
    }
    if (want) {
      const tnefSel = /^(\d+)\/(\d+)$/.exec(want);
      if (tnefSel) {
        const outer = atts.find((a) => a.index === +tnefSel[1]);
        const inner = outer && outer.tnef && outer.tnef.attachments[+tnefSel[2]];
        if (!inner) return 'Error: TNEF entry ' + want + ' not found.';
        return toDataUrl(inner.data, inner.magic.mime);
      }
      const a = /^\d+$/.test(want) ? atts.find((x) => x.index === +want) : atts.find((x) => x.name === want) || atts.find((x) => (x.name || '').toLowerCase() === want.toLowerCase());
      if (!a) return 'Error: attachment "' + want + '" not found. Available: ' + (atts.map((x) => x.index + '=' + (x.name || '(unnamed)')).join(', ') || '(none)');
      return toDataUrl(a.data, a.magic.mime === 'application/octet-stream' && a.declaredType && a.declaredType.includes('/') ? a.declaredType : a.magic.mime);
    }
    const L = [];
    title(L, label);
    if (!atts.length) L.push('No attachments found.');
    for (const a of atts) pushAttachment(L, a);
    L.push('');
    L.push('Set the attachment parameter to an index or file name (or "i/j" for entry j inside TNEF attachment i) to retrieve the payload as a data URL.');
    return L.join('\n');
  });
}

export function msgParse(input, msgAttachment) {
  return safeReport(() => {
    const r = inputBytes(input); if (r.error) return r.error;
    const m = parseMsg(r.bytes);
    if (m.error) return 'Error: ' + m.error;
    const want = String(msgAttachment == null ? '' : msgAttachment).trim();
    if (want) {
      const a = /^\d+$/.test(want) ? m.flatAttachments.find((x) => x.index === +want) : m.flatAttachments.find((x) => x.name === want);
      if (!a) return 'Error: attachment "' + want + '" not found.';
      if (a.message && !a.data.length) return 'Error: attachment ' + want + ' is an embedded message (shown in the report), not a file.';
      return toDataUrl(a.data, a.magic.mime);
    }
    const L = [];
    title(L, 'Outlook Message (.msg)');
    const show = (msg, indent) => {
      const p = msg.props;
      kv(L, indent + 'Subject', printable(msg.subject));
      kv(L, indent + 'Message class', msg.messageClass);
      kv(L, indent + 'Sender', printable((p[0x0c1a] || '') + ' <' + (p[0x5d01] || p[0x0c1f] || '') + '>'));
      if (p[0x0042] || p[0x0065]) kv(L, indent + 'Sent representing', printable((p[0x0042] || '') + ' <' + (p[0x5d02] || p[0x0065] || '') + '>'));
      if (p[0x0e04]) kv(L, indent + 'Display To', printable(p[0x0e04]));
      if (p[0x0e03]) kv(L, indent + 'Display Cc', printable(p[0x0e03]));
      if (p[0x1035]) kv(L, indent + 'Message-ID', printable(p[0x1035]));
      for (const [id, label] of [[0x0039, 'Submitted'], [0x0e06, 'Delivered'], [0x3007, 'Created'], [0x3008, 'Modified']]) if (msg.fixed[id]) kv(L, indent + label, msg.fixed[id]);
      if (msg.recipients.length) { L.push(indent + 'Recipients:'); for (const rc of msg.recipients) L.push(indent + '  ' + (rc.type || '?').padEnd(4) + ' ' + printable(rc.name) + ' <' + printable(rc.address) + '>' + (rc.addressType ? ' (' + rc.addressType + ')' : '')); }
      const other = Object.entries(p).filter(([id, v]) => MSG_PROPS[id] && ![0x0037, 0x001a, 0x0c1a, 0x5d01, 0x0c1f, 0x0042, 0x0065, 0x5d02, 0x0e04, 0x0e03, 0x1035, 0x007d, 0x1000, 0x1013, 0x1009].includes(+id) && typeof v === 'string' && v !== '');
      for (const [id, v] of other) kv(L, indent + MSG_PROPS[id], printable(v));
      if (msg.headers.length) { L.push(indent + 'Transport headers:'); for (const h of msg.headers) L.push(indent + '  ' + h.name + ': ' + printable(h.decoded)); }
      if (msg.attachments.length) {
        L.push(indent + 'Attachments:');
        for (const a of msg.attachments) {
          L.push(indent + '  [' + a.index + '] ' + printable(a.name || '(unnamed)') + '  ' + (a.message ? 'embedded message' : a.size + ' bytes, ' + a.magic.label) + (a.mime ? '  mime ' + a.mime : '') + (a.method !== undefined ? '  method ' + a.method : ''));
          if (!a.message) { L.push(indent + '      md5 ' + a.md5 + '  sha256 ' + a.sha256); if (a.flags.length) L.push(indent + '      flags: ' + a.flags.join(', ')); }
          if (a.tnef && !a.tnef.error) for (const t of a.tnef.attachments) L.push(indent + '      TNEF entry: ' + printable(t.name) + ' ' + t.size + ' bytes ' + t.magic.label);
          if (a.message) { L.push(indent + '      --- embedded message ---'); show(a.message, indent + '      '); }
        }
      }
      if (msg.body) { L.push(indent + '--- plain text body (' + msg.body.length + ' chars) ---'); L.push(msg.body); }
      if (msg.html) { L.push(indent + '--- HTML body (' + msg.html.length + ' chars) ---'); L.push(msg.html); }
      if (msg.rtf !== undefined) {
        if (msg.rtfHtml) { L.push(indent + '--- HTML recovered from the compressed RTF body (' + msg.rtfHtml.length + ' chars) ---'); L.push(msg.rtfHtml); }
        L.push(indent + '--- compressed RTF body, decompressed (' + (msg.rtf || '').length + ' chars)' + (msg.rtfError ? ' [' + msg.rtfError + ']' : '') + ' ---'); L.push(msg.rtf || '');
      }
    };
    show(m, '');
    if (m.urls.length) { section(L, 'URLs (' + m.urls.length + ')'); for (const u of m.urls) L.push('  ' + printable(u.url)); }
    pushFindings(L, m.findings);
    pushWarnings(L, m.warnings);
    return L.join('\n');
  });
}

export const OPS = guardOps([
  { id: 'eml_parse', name: 'Email Parse', category: 'document_analysis', func: emlParse, params: [] },
  { id: 'eml_attachments', name: 'Email Attachments', category: 'document_analysis', func: emlAttachments, params: ['emlAttachment'] },
  { id: 'msg_parse', name: 'Outlook MSG Parse', category: 'document_analysis', func: msgParse, params: ['msgAttachment'] },
]);
export const PARAMS = {
  emlAttachment: { type: 'string', label: 'Attachment', description: 'Index or file name of the attachment to return as a data URL ("i/j" selects entry j inside TNEF attachment i); empty lists all attachments', default: '' },
  msgAttachment: { type: 'string', label: 'Attachment', description: 'Index or file name of the attachment to return as a data URL; empty shows the full report', default: '' },
};
