// Analyst-artefact head: the things security analysts paste that are neither an
// encoding chain nor a cipher. Reuses the tool's own recognisers wherever one exists:
//   - binary/iocScan.js           indicators (URL, domain, IPv4 / IPv6, e-mail, registry, paths,
//                                 wallets, cloud / service key shapes, suspicious command lines)
//   - security/defang.js          defanged indicators (refang, then classify)
//   - binary/fileIdentify.js      text and script identification of the Files view
//   - binary/scriptDeobfuscate.js launcher commands and static script deobfuscation
//   - security/unicodeStego.js    invisible-Unicode classification
//   - hashing (structure.js)      password hashes inside credential lines
// and adds small recognisers for artefacts that had no home: timestamps, UUIDs, hex dump
// listings, byte arrays, credential lines, header blocks, log lines, lists of one kind of
// indicator, and values embedded inside a command line / script / log line.
//
// Every hypothesis: { head, family, label, p, evidence, next }. p is a rule confidence:
// 0.95+ only for fixed shapes with a checksum or an unambiguous syntax, about 0.8 where a
// shape is typical but not unique (a 10-digit number in the plausible date range), and
// below 0.6 for "possibly". Key formats are labelled "looks like": nothing is ever checked
// against a service, nothing leaves the browser.
import { refangUrl } from '../../security/defang.js';
import { LAUNCHERS, deobfuscateLayers } from '../../binary/scriptDeobfuscate.js';
import { invisibleUnicodeCounts } from '../../security/unicodeStego.js';
import { hashHypotheses } from './structure.js';
import { magicOf, chainOps } from './layers.js';

const TE = new TextEncoder();
const HEAD_CHARS = 65536;

// Catalogue ids this head may suggest (tests check them against opCatalog.js).
export const ARTIFACT_OPS = new Set([
  'from_unix_timestamp', 'from_windows_filetime', 'parse_datetime', 'util_timestamp_identify', 'parse_hexdump',
  'ipv4_parse', 'ipv6_parse', 'ip_cidr_parse', 'punycode_decode', 'refang_url', 'refang_ip',
  'extract_ips', 'extract_domains', 'extract_urls', 'extract_emails', 'extract_hashes', 'extract_uuids', 'extract_macs',
  'regex_extract', 'base64_decode', 'base64_url_decode', 'util_decode_codepage', 'hex_decode', 'url_decode', 'decimal_decode', 'base32_decode',
  'generate_totp', 'otpauth_inspect', 'vbe_decode', 'ps_char_array_decode', 'js_fromcharcode_decode', 'parse_http_headers',
  'parse_email_headers', 'verify_password_hash', 'identify_hash', 'crack_hash', 'shellcode_disasm',
  'zero_width_decode', 'unicode_tags_decode', 'vs_smuggle_decode', 'bidi_trojan_detect', 'confusables_detect', 'unicode_stego_detect',
]);

const op = (id, params) => (params ? { kind: 'op', id, params } : { kind: 'op', id });
const view = (id, extra) => ({ kind: 'view', id, ...(extra || {}) });
const recipe = (ops) => ({ kind: 'recipe', ops });
const H = (head, family, label, p, evidence, next) => ({ head, family, label, p, evidence: evidence || {}, next: next || [] });
const clip = (s, n = 120) => (s.length > n ? s.slice(0, n) + '...' : s);
const reEsc = (s) => s.replace(/[.*+?^${}()|[\]\\/]/g, '\\$&');

let iocMod = null;
async function iocScan() {
  if (!iocMod) { try { iocMod = await import('../../binary/iocScan.js'); } catch { iocMod = {}; } }
  return iocMod;
}

// ---------------------------------------------------------------------------------------------
// invisible Unicode (zero-width payloads, Unicode Tags, variation selectors, bidi, lookalikes)
// ---------------------------------------------------------------------------------------------
function hiddenUnicode(text) {
  if (!/[^\x00-\x7f]/.test(text)) return [];
  const s = text.slice(0, 200000).replace(/^﻿/, '');
  const c = invisibleUnicodeCounts(s);
  const out = [];
  // emoji presentation selectors (U+FE0E / U+FE0F) and emoji ZWJ sequences / tag flags are ordinary text
  const vs = c.vs - (s.match(/[︎️]/g) || []).length;
  const emojiZwj = (s.match(/\p{Extended_Pictographic}️?‍(?=\p{Extended_Pictographic})/gu) || []).length;
  const zw = c.zw - emojiZwj;
  const tagFlags = (s.match(/\u{1F3F4}[\u{E0061}-\u{E007A}]+\u{E007F}/gu) || []).reduce((n, m) => n + [...m].length - 1, 0);
  const tag = c.tag - tagFlags;
  const visible = [...s].length - zw - Math.max(0, tag) - Math.max(0, vs);
  const ev = (n, kind) => ({ hidden: n, technique: kind, visibleCharacters: visible });
  if (tag >= 2) out.push(H('unicode', 'unicode-tags', `Text with ${tag} hidden characters (Unicode Tags, ASCII smuggling)`, 0.97, ev(tag, 'Unicode Tags U+E0000 block'), [op('unicode_tags_decode'), op('unicode_stego_detect')]));
  if (vs >= 2) out.push(H('unicode', 'variation-selectors', `Text with ${vs} hidden characters (variation selectors carrying bytes)`, 0.95, ev(vs, 'variation selectors'), [op('vs_smuggle_decode'), op('unicode_stego_detect')]));
  if (zw >= 8 && /[​]/.test(s) && /[‌]/.test(s)) out.push(H('unicode', 'zero-width', `Text with ${zw} hidden characters (zero-width binary payload)`, 0.97, ev(zw, 'zero-width binary'), [op('zero_width_decode'), op('unicode_stego_detect')]));
  else if (zw >= 1) out.push(H('unicode', 'zero-width', `Text with ${zw} hidden zero-width character${zw > 1 ? 's' : ''}`, zw >= 3 ? 0.85 : 0.7, ev(zw, 'zero-width'), [op('unicode_stego_detect'), op('zero_width_decode')]));
  if (c.bidi >= 1) {
    const trojan = (s.match(/[‪-‮⁦-⁩]/g) || []).length;
    if (trojan) out.push(H('unicode', 'bidi', `Text with ${trojan} bidirectional control character${trojan > 1 ? 's' : ''} (reordered display, Trojan Source)`, 0.92, { controls: trojan }, [op('bidi_trojan_detect')]));
  }
  // mixed-script lookalikes: a word or domain that mixes Latin with Cyrillic / Greek letters
  const mixed = (s.match(/[\p{L}\p{N}.-]+/gu) || []).filter(w => /\p{Script=Latin}/u.test(w) && /[\p{Script=Cyrillic}\p{Script=Greek}]/u.test(w));
  if (mixed.length) {
    const dom = mixed.find(w => /^[\p{L}\p{N}-]+(\.[\p{L}\p{N}-]+)+$/u.test(w));
    out.push(dom
      ? H('unicode', 'confusables', `Lookalike domain (Latin mixed with Cyrillic / Greek letters): ${clip(dom, 60)}`, 0.93, { word: dom, lookalikes: c.conf }, [op('confusables_detect')])
      : H('unicode', 'confusables', `Text with lookalike letters (${mixed.length} word${mixed.length > 1 ? 's' : ''} mix Latin with Cyrillic / Greek)`, 0.8, { words: mixed.slice(0, 5), lookalikes: c.conf }, [op('confusables_detect')]));
  }
  return out;
}

// ---------------------------------------------------------------------------------------------
// timestamps, UUIDs, fingerprints, MAC, IBAN, TOTP secrets, data: and otpauth: URIs
// ---------------------------------------------------------------------------------------------
// plausible date range for bare numbers: 1995-01-01 .. 2040-01-01 (outside it a number is just a number)
const TS_MIN = 788918400, TS_MAX = 2208988800;
const isoOf = (sec) => new Date(sec * 1000).toISOString().replace('T', ' ').replace(/\.000Z$|Z$/, ' UTC');

function timestampHyps(t) {
  let m;
  if ((m = /^(\d{10})(?:\.(\d{1,9}))?$/.exec(t))) {
    const s = +m[1];
    if (s >= TS_MIN && s <= TS_MAX) return [H('artefact', 'timestamp', `Unix timestamp (seconds): ${isoOf(s)}`, 0.8, { seconds: s }, [op('from_unix_timestamp', { unit: 'seconds' }), op('util_timestamp_identify')])];
  }
  const units = { 13: ['milliseconds', 1e3], 16: ['microseconds', 1e6], 19: ['nanoseconds', 1e9] };
  if (/^\d+$/.test(t) && units[t.length]) {
    const [unit, div] = units[t.length];
    const s = Number(BigInt(t) / BigInt(div));
    if (s >= TS_MIN && s <= TS_MAX) return [H('artefact', 'timestamp', `Unix timestamp (${unit}): ${isoOf(s)}`, 0.8, { seconds: s }, [op('from_unix_timestamp', { unit }), op('util_timestamp_identify')])];
  }
  if (/^\d{17,18}$/.test(t)) {
    const s = Number(BigInt(t) / 10000000n) - 11644473600;
    if (s >= TS_MIN && s <= TS_MAX) return [H('artefact', 'timestamp', `Windows FILETIME: ${isoOf(s)}`, 0.8, { seconds: s }, [op('from_windows_filetime'), op('util_timestamp_identify')])];
  }
  if (/^\d{4}-\d{2}-\d{2}(?:[T ]\d{2}:\d{2}(?::\d{2}(?:[.,]\d{1,9})?)?\s?(?:Z|[+-]\d{2}:?\d{2})?)?$/.test(t) && !Number.isNaN(Date.parse(t.replace(' ', 'T').replace(',', '.')))) {
    return [H('artefact', 'timestamp', /[T ]\d/.test(t.slice(10)) ? 'ISO 8601 date and time' : 'ISO 8601 date', 0.92, { value: t }, [op('parse_datetime'), op('util_timestamp_identify')])];
  }
  if (/^(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun), \d{1,2} (?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec) \d{4} \d{2}:\d{2}(?::\d{2})? (?:[+-]\d{4}|GMT|UTC|[A-Z]{3})$/.test(t)) {
    return [H('artefact', 'timestamp', 'RFC 2822 date (e-mail / HTTP)', 0.92, { value: t }, [op('parse_datetime')])];
  }
  return [];
}

const UUID_VERSIONS = { 1: 'time-based', 2: 'DCE security', 3: 'MD5 name-based', 4: 'random', 5: 'SHA-1 name-based', 6: 'reordered time-based', 7: 'Unix-time ordered', 8: 'custom' };
function uuidHyps(t) {
  const m = /^\{?([0-9a-f]{8})-([0-9a-f]{4})-([0-9a-f]{4})-([0-9a-f]{4})-([0-9a-f]{12})\}?$/i.exec(t);
  if (!m) return [];
  const hex = (m[1] + m[2] + m[3] + m[4] + m[5]).toLowerCase();
  if (/^0+$/.test(hex)) return [H('artefact', 'uuid', 'Nil UUID (all zero)', 0.95, {}, [])];
  const ver = parseInt(m[3][0], 16);
  const rfc = /^[89ab]/i.test(m[4]);
  const ev = { version: ver, variant: rfc ? 'RFC 9562' : /^[cd]/i.test(m[4]) ? 'Microsoft (legacy GUID)' : 'NCS / other' };
  if (rfc && ver === 1) { const ts = (BigInt('0x' + m[3].slice(1) + m[2] + m[1]) - 0x01b21dd213814000n) / 10000000n; ev.created = isoOf(Number(ts)); }
  if (rfc && ver === 7) ev.created = isoOf(parseInt(hex.slice(0, 12), 16) / 1000);
  if (rfc && UUID_VERSIONS[ver]) return [H('artefact', 'uuid', `UUID version ${ver} (${UUID_VERSIONS[ver]})${ev.created ? ', created ' + ev.created : ''}`, 0.95, ev, [])];
  return [H('artefact', 'uuid', 'GUID / UUID (non-standard version or variant)', 0.85, ev, [])];
}

function ibanOk(s) {
  const r = s.slice(4) + s.slice(0, 4);
  let rem = 0;
  for (const ch of r) { const v = /\d/.test(ch) ? ch : String(ch.charCodeAt(0) - 55); for (const d of v) rem = (rem * 10 + +d) % 97; }
  return rem === 1;
}

function shapeHyps(t, compact) {
  const out = [];
  let m;
  // MAC address (EUI-48), Cisco dotted form
  if (/^[0-9A-Fa-f]{2}([:-])(?:[0-9A-Fa-f]{2}\1){4}[0-9A-Fa-f]{2}$/.test(t) || /^[0-9a-f]{4}\.[0-9a-f]{4}\.[0-9a-f]{4}$/i.test(t)) {
    const b0 = parseInt(t.replace(/[^0-9a-f]/gi, '').slice(0, 2), 16);
    const flags = [b0 & 1 ? 'multicast' : 'unicast', b0 & 2 ? 'locally administered' : 'globally unique (vendor OUI)'];
    out.push(H('artefact', 'mac', `MAC address (${flags.join(', ')})`, 0.92, { flags }, []));
    return out;
  }
  // colon-hex digests: certificate / SSH fingerprints
  if ((m = /^(?:(MD5|SHA1|SHA256):)?((?:[0-9A-Fa-f]{2}:){15,63}[0-9A-Fa-f]{2})$/i.exec(t))) {
    const n = (m[2].length + 1) / 3;
    const kind = { 16: 'MD5', 20: 'SHA-1', 32: 'SHA-256', 48: 'SHA-384', 64: 'SHA-512' }[n];
    if (kind) out.push(H('artefact', 'fingerprint', `${kind} fingerprint (${n} colon-separated bytes, certificate or SSH key)`, m[1] ? 0.95 : 0.85, { bytes: n }, []));
    return out;
  }
  if (/^SHA256:[A-Za-z0-9+/]{43}=?$/.test(t)) return [H('artefact', 'fingerprint', 'SSH key fingerprint (SHA-256)', 0.97, {}, [])];
  // IBAN (mod-97 checksum)
  if (/^[A-Z]{2}\d{2}[A-Z0-9]{11,30}$/.test(compact) && ibanOk(compact)) return [H('artefact', 'iban', `IBAN (${compact.slice(0, 2)}, checksum valid)`, 0.97, { country: compact.slice(0, 2), length: compact.length }, [])];
  // otpauth:// provisioning URIs
  if (/^otpauth(?:-migration)?:\/\//i.test(t)) return [H('artefact', 'otpauth', /^otpauth-migration/i.test(t) ? 'Authenticator export URI (otpauth-migration)' : 'OTP provisioning URI (otpauth, holds the 2FA secret)', 0.97, {}, [op('otpauth_inspect')])];
  // data: URI
  if ((m = /^data:([\w.+-]+\/[\w.+-]+)?((?:;[\w-]+=[^;,]*)*)(;base64)?,/i.exec(t))) {
    const mime = m[1] || 'text/plain';
    return [H('format', 'data-uri', `data: URI (${mime}${m[3] ? ', Base64' : ''})`, 0.97, { mime, payloadLength: t.length - m[0].length },
      [recipe([{ id: 'regex_extract', params: { pattern: '^data:[^,]*,([\\s\\S]*)$', group: 1 } }, m[3] ? 'base64_decode' : 'url_decode'])])];
  }
  // Base32 secret (TOTP seeds are Base32, 16 to 64 characters, often grouped in fours)
  const b32 = t.replace(/[\s-]/g, '').toUpperCase();
  if (/^[A-Z2-7]{16,64}={0,6}$/.test(b32) && /[2-7]/.test(b32) && /[A-Z]/.test(b32) && (t === t.toUpperCase() || t === t.toLowerCase()) && (b32.replace(/=+$/, '').length % 8 === 0 || [16, 26, 32, 52].includes(b32.replace(/=+$/, '').length))) {
    out.push(H('artefact', 'base32-secret', `Base32 value (${Math.floor(b32.replace(/=+$/, '').length * 5 / 8)} bytes), the usual shape of a TOTP / 2FA secret`, 0.6, { length: b32.length }, [op('base32_decode'), op('generate_totp')]));
  }
  return out;
}

// ---------------------------------------------------------------------------------------------
// indicators (single value, defanged value, lists of one kind)
// ---------------------------------------------------------------------------------------------
const DEFANG_EXTRA = [[/\[\s*\.\s*\]|\(\s*\.\s*\)|\{\s*\.\s*\}|\[dot\]|\(dot\)/gi, '.'], [/\[\s*:\s*\]/g, ':'], [/\[@\]|\(at\)|\[at\]/gi, '@'], [/\[\/\]/g, '/'], [/^fxp:/i, 'ftp:']];
function refang(t) {
  let r = refangUrl(t);
  for (const [re, rep] of DEFANG_EXTRA) r = r.replace(re, rep);
  return r.replace(/hxxp/gi, (x) => x.replace(/x/g, 't').replace(/X/g, 'T'));
}

const KIND_TEXT = {
  ipv4: ['IPv4 address', 'IPv4 addresses', 'extract_ips'], ipv6: ['IPv6 address', 'IPv6 addresses', 'extract_ips'],
  cidr: ['CIDR range', 'CIDR ranges', 'ip_cidr_parse'], domain: ['domain name', 'domain names', 'extract_domains'],
  url: ['URL', 'URLs', 'extract_urls'], email: ['e-mail address', 'e-mail addresses', 'extract_emails'],
  uuid: ['UUID', 'UUIDs', 'extract_uuids'], mac: ['MAC address', 'MAC addresses', 'extract_macs'],
  md5: ['MD5-length hex digest', 'MD5-length hex digests', 'extract_hashes'], sha1: ['SHA-1-length hex digest', 'SHA-1-length hex digests', 'extract_hashes'],
  sha256: ['SHA-256-length hex digest', 'SHA-256-length hex digests', 'extract_hashes'], sha512: ['SHA-512-length hex digest', 'SHA-512-length hex digests', 'extract_hashes'],
};

// file extensions that are also TLDs: a bare "name.ext" in a list is a file name, not a domain
const FILE_EXT_TLDS = new Set('py sh md pl ps rs so pm ml mk am in as do mo sc cf zip mov app run inc bin sys log ini cfg dat tmp bak js cs vb ts'.split(' '));
/** Kind of one indicator token, or null. ioc: the iocScan module. inList: the token is one line of a list (lenient domain check). */
function tokenKind(tok, ioc, inList = false) {
  if (!tok || tok.length > 2048) return null;
  if (/^(?:https?|ftps?|wss?|smb|file):\/\/[^\s/?#]+\S*$/i.test(tok)) return 'url';
  let m;
  if ((m = /^((?:\d{1,3}\.){3}\d{1,3})(?::\d{1,5})?$/.exec(tok))) return ioc.classifyIPv4 && ioc.classifyIPv4(m[1]) ? 'ipv4' : null;
  if ((m = /^((?:\d{1,3}\.){3}\d{1,3})\/(\d{1,2})$/.exec(tok))) return ioc.classifyIPv4 && (ioc.classifyIPv4(m[1]) || m[1] === '0.0.0.0') && +m[2] <= 32 ? 'cidr' : null;
  if ((m = /^([0-9a-f:]+)\/(\d{1,3})$/i.exec(tok)) && tok.includes(':')) return ioc.validIPv6 && ioc.validIPv6(m[1]) && +m[2] <= 128 ? 'cidr' : null;
  if (/^[0-9a-f:.]+$/i.test(tok) && (tok.match(/:/g) || []).length >= 2 && /::|^[0-9a-f]{1,4}(?::[0-9a-f]{1,4}){7}$/i.test(tok)) return ioc.validIPv6 && ioc.validIPv6(tok) ? 'ipv6' : null;
  if (/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(tok)) return 'uuid';
  if (/^[0-9A-Fa-f]{2}([:-])(?:[0-9A-Fa-f]{2}\1){4}[0-9A-Fa-f]{2}$/.test(tok)) return 'mac';
  if (/^[0-9a-f]+$/i.test(tok)) return { 32: 'md5', 40: 'sha1', 64: 'sha256', 128: 'sha512' }[tok.length] || null;
  if ((m = /^[A-Za-z0-9._%+-]{1,64}@((?:[A-Za-z0-9-]{1,63}\.)+[A-Za-z]{2,24})$/.exec(tok))) return ioc.domainOk && ioc.domainOk(m[1].toLowerCase(), 'email') ? 'email' : null;
  if (/^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,24}|xn--[a-z0-9-]{1,59})$/i.test(tok)) {
    if (!ioc.domainOk) return null;
    const lower = tok.toLowerCase();
    if (ioc.domainOk(lower, tok.includes('xn--') ? 'url' : null)) return 'domain';
    return inList && !FILE_EXT_TLDS.has(lower.split('.').pop()) && ioc.domainOk(lower, 'url') ? 'domain' : null;
  }
  return null;
}

async function indicatorHyps(t, lines, more = false) {
  const ioc = await iocScan();
  const out = [];
  const defanged = (s) => refang(s) !== s;
  // a list: two or more lines (or comma / whitespace separated tokens), every one the same kind
  let toks = lines.length >= 2 ? lines.map(l => l.trim()).filter(Boolean) : [];
  if (toks.length < 2 && lines.length === 1 && /[\s,;]/.test(t) && !/[=:]\s/.test(t)) toks = t.split(/[\s,;]+/).filter(Boolean);
  if (toks.length >= 2 && toks.length <= 20000) {
    const anyDefanged = toks.some(defanged);
    const kinds = toks.map(x => tokenKind(anyDefanged ? refang(x) : x, ioc, true));
    if (kinds.every(Boolean)) {
      const counts = {};
      for (const k of kinds) counts[k] = (counts[k] || 0) + 1;
      const ks = Object.keys(counts);
      const pre = anyDefanged ? 'defanged ' : '';
      if (ks.length === 1) {
        const [, plural, opId] = KIND_TEXT[ks[0]];
        out.push(H('indicator', 'indicator-list', `${toks.length}${more ? '+' : ''} ${pre}${plural}`, 0.95, { kind: ks[0], count: toks.length, first: clip(toks[0], 60) },
          anyDefanged ? [op(ks[0] === 'ipv4' ? 'refang_ip' : 'refang_url'), op(opId)] : [op(opId)]));
      } else {
        const desc = ks.map(k => `${counts[k]} ${counts[k] > 1 ? KIND_TEXT[k][1] : KIND_TEXT[k][0]}`).join(', ');
        out.push(H('indicator', 'indicator-list', `List of ${toks.length} ${pre}indicators (${desc})`, 0.9, { kinds: counts },
          anyDefanged ? [op('refang_url')] : [op(KIND_TEXT[ks[0]][2])]));
      }
      return out;
    }
  }
  if (lines.length !== 1) return out;
  // one value
  const isDef = defanged(t);
  const v = isDef ? refang(t) : t;
  const k = tokenKind(v, ioc);
  const pre = isDef ? 'Defanged ' : '';
  const refangOp = (kind) => (kind === 'ipv4' || kind === 'ipv6' ? op('refang_ip') : op('refang_url'));
  if (k === 'ipv4') {
    const c = ioc.classifyIPv4(v.split(':')[0]);
    out.push(H('indicator', 'ipv4', `${pre}${isDef ? 'IPv4' : 'IPv4'} address (${c.scope})`, 0.95, { scope: c.scope, ...(isDef ? { refanged: v } : {}) }, isDef ? [refangOp(k), op('ipv4_parse')] : [op('ipv4_parse')]));
  } else if (k === 'ipv6') out.push(H('indicator', 'ipv6', `${pre}IPv6 address`, 0.92, isDef ? { refanged: v } : {}, isDef ? [refangOp(k)] : [op('ipv6_parse')]));
  else if (k === 'cidr') out.push(H('indicator', 'cidr', `${pre}CIDR range`, 0.95, {}, [op('ip_cidr_parse')]));
  else if (k === 'email') out.push(H('indicator', 'email', `${pre}E-mail address`, 0.95, isDef ? { refanged: v } : {}, isDef ? [refangOp(k)] : []));
  else if (k === 'domain') {
    const puny = /(^|\.)xn--/i.test(v);
    out.push(H('indicator', 'domain', puny ? `${pre}Punycode (IDN) domain name` : `${pre}Domain name`, puny ? 0.93 : 0.85, isDef ? { refanged: v } : {}, isDef ? [refangOp(k)] : puny ? [op('punycode_decode')] : []));
  } else if (k === 'url' && isDef) out.push(H('indicator', 'url', `Defanged URL: ${clip(v, 80)}`, 0.95, { refanged: v }, [refangOp(k), op('extract_urls')]));
  else if (isDef && /^[\w.-]+\.[a-z]{2,24}(?:[/:?#]\S*)?$/i.test(v)) out.push(H('indicator', 'domain', `Defanged domain or URL: ${clip(v, 80)}`, 0.9, { refanged: v }, [refangOp('domain')]));
  else if (isDef && /^(?:https?|ftp):\/\//i.test(v)) out.push(H('indicator', 'url', `Defanged URL: ${clip(v, 80)}`, 0.93, { refanged: v }, [refangOp('url')]));
  if (out.length || !ioc.extractIocs) return out;
  // whole-input indicators from the indicator extractor: keys, wallets, registry, paths
  let r = null;
  try { r = ioc.extractIocs(TE.encode(t)); } catch { r = null; }
  const whole = r && r.indicators.find(i => i.value === t || i.value === t.replace(/[.,;]+$/, ''));
  if (!whole) return out;
  const tag = (whole.tags || [])[0];
  const LABEL = {
    cloud_credential: [`Looks like ${/^[AEIOU]/i.test(tag || 'c') ? 'an' : 'a'} ${tag || 'cloud / service credential'} (format only, not checked)`, 0.9],
    bitcoin: [`Bitcoin address (${tag || 'checksum valid'})`, 0.95], ethereum: [`Ethereum address (${tag || ''})`, whole.confidence === 'high' ? 0.93 : 0.8],
    monero: [`Monero address (${tag || 'checksum valid'})`, 0.95], onion: [`Onion service address (${tag || ''})`, 0.95],
    registry: ['Windows registry key' + (tag ? ` (${tag})` : ''), 0.9], windows_path: ['Windows file path', 0.88], unc_path: ['UNC network path', 0.9],
    unix_path: ['Unix file path', 0.8], named_pipe: ['Windows named pipe', 0.9], telegram_bot_token: ['Looks like a Telegram bot token (format only, not checked)', 0.9],
    discord_webhook: ['Discord webhook URL', 0.95], user_agent: ['HTTP User-Agent string', 0.88],
  }[whole.category];
  if (LABEL) out.push(H('indicator', whole.category, LABEL[0].replace(/ \(\)$/, ''), LABEL[1], { category: whole.category, tags: whole.tags }, []));
  return out;
}

// ---------------------------------------------------------------------------------------------
// credential lines: /etc/shadow, pwdump / secretsdump, NetNTLM, user:hash
// ---------------------------------------------------------------------------------------------
function credentialHyps(t, ops) {
  let m;
  if ((m = /^([^:\s]{1,64})::([^:\s]{0,64}):([0-9a-f]{16}):([0-9a-f]{32}):([0-9a-f]{40,})$/i.exec(t))) {
    return [H('hash', 'netntlmv2', `NetNTLMv2 challenge-response for ${m[2] ? m[2] + '\\' : ''}${m[1]} (offline-crackable format)`, 0.97, { user: m[1], domain: m[2] }, [])];
  }
  if ((m = /^([^:\s]{1,64})::([^:\s]{0,64}):([0-9a-f]{48}):([0-9a-f]{48}):([0-9a-f]{16})$/i.exec(t))) {
    return [H('hash', 'netntlmv1', `NetNTLMv1 challenge-response for ${m[2] ? m[2] + '\\' : ''}${m[1]} (offline-crackable format)`, 0.97, { user: m[1], domain: m[2] }, [])];
  }
  if ((m = /^([^:\s]{1,64}):(\d{1,10}):([0-9a-f]{32}):([0-9a-f]{32}):[^\s]*$/i.exec(t))) {
    const emptyLm = /^aad3b435b51404eeaad3b435b51404ee$/i.test(m[3]);
    return [H('hash', 'pwdump', `Windows account hash line (pwdump / secretsdump): ${m[1]}, RID ${m[2]}, NT hash${emptyLm ? ' (LM empty)' : ' and LM hash'}`, 0.97, { user: m[1], rid: +m[2], nt: m[4] },
      [recipe([{ id: 'regex_extract', params: { pattern: '^[^:]+:\\d+:[0-9a-fA-F]{32}:([0-9a-fA-F]{32})', group: 1 } }, { id: 'crack_hash', params: { hashType: 'ntlm' } }]), op('identify_hash')])];
  }
  // /etc/shadow (9 fields) and user:hash pairs
  if ((m = /^([^:\s]{1,64}):([^:\s]+)(:(\d*):(\d*):(\d*):(\d*):(\d*):(\d*):?[^:\s]*)?$/.exec(t))) {
    const user = m[1], hash = m[2], shadow = !!m[3];
    if (/^[!*]+$/.test(hash) && shadow) return [H('hash', 'shadow', `/etc/shadow entry for ${user} (no password set or locked)`, 0.95, { user }, [])];
    const hh = hashHypotheses(hash, ops);
    if (hh.length && hh[0].p >= 0.6 && (shadow || hh[0].family === 'password-hash' || /^[0-9a-f]+$/i.test(hash))) {
      const name = hh[0].label.replace(/^Password hash: /, '');
      const verify = ops.has('verify_password_hash') ? 'verify_password_hash' : 'identify_hash';
      const next = hh[0].family === 'password-hash' ? [op(verify, { storedHash: hash }), op('identify_hash')] : [op('identify_hash')];
      return [H('hash', shadow ? 'shadow' : 'user-hash', `${shadow ? '/etc/shadow entry' : 'user:hash pair'} for ${user}: ${name}`, shadow ? Math.min(0.97, hh[0].p) : Math.min(0.9, hh[0].p), { user, hash: clip(hash, 80) }, next)];
    }
  }
  return [];
}

// algorithm-labelled digests: sha256:<hex> (container digests), md5=<hex>, SHA1:<hex>
const DIGEST_LEN = { md5: 32, sha1: 40, 'sha-1': 40, sha224: 56, sha256: 64, 'sha-256': 64, sha384: 96, sha512: 128, 'sha-512': 128 };
function labelledDigestHyps(t) {
  const m = /^(md5|sha-?1|sha224|sha-?256|sha384|sha-?512)[:=]([0-9a-f]+)$/i.exec(t);
  if (!m) return [];
  const alg = m[1].toLowerCase();
  if (DIGEST_LEN[alg] !== m[2].length && DIGEST_LEN[alg.replace('-', '')] !== m[2].length) return [];
  return [H('hash', 'labelled-digest', `${m[1].toUpperCase().replace(/^SHA-?/, 'SHA-')} digest (labelled, ${m[2].length / 2} bytes)`, 0.95, { algorithm: alg }, [op('identify_hash')])];
}

// Windows registry export (.reg): hex / hex(2) / hex(7) values decoded
function regHyps(t, lines) {
  const vals = [...t.matchAll(/^\s*(?:"[^"\r\n]*"|@)=(hex(?:\(([0-9a-f]{1,2})\))?):((?:[0-9a-f]{2}(?:,\\?\s*)?)+)/gim)];
  const isExport = /^(?:Windows Registry Editor Version 5\.00|REGEDIT4)/.test(t) || /^\[HKEY_[A-Z_]+(?:\\[^\]\r\n]*)?\]/m.test(t);
  if (!vals.length) return isExport ? [H('format', 'reg', 'Windows registry export (.reg)', 0.93, {}, [])] : [];
  const v = vals.reduce((a, b) => (b[3].length > a[3].length ? b : a));
  const b = bytesFromHex(v[3].replace(/[^0-9a-f]/gi, ''));
  const type = v[2] ? { 2: 'REG_EXPAND_SZ', 7: 'REG_MULTI_SZ', b: 'REG_QWORD', 0: 'REG_NONE' }[v[2].toLowerCase()] || 'hex(' + v[2] + ')' : 'REG_BINARY';
  let what = describeBytes(b);
  if (!what && b.length >= 4 && b.length % 2 === 0) { let z = 0; for (let i = 1; i < b.length; i += 2) if (b[i] === 0) z++; if (z / (b.length / 2) > 0.85) what = 'UTF-16 text'; }
  const label = `${isExport ? 'Windows registry export (.reg)' : 'Registry value'} with a ${type} value of ${b.length} bytes${what ? ' > ' + what : ''}`;
  return [H('format', 'reg', label, isExport || lines.length === 1 ? 0.93 : 0.85, { valueType: type, bytes: b.length },
    [recipe([{ id: 'regex_extract', params: { pattern: '=hex(?:\\([0-9a-fA-F]{1,2}\\))?:((?:[0-9a-fA-F]{2},?\\\\?\\s*)+)', group: 1 } }, 'hex_decode'])])];
}

// ---------------------------------------------------------------------------------------------
// hex dump listings, byte arrays, character-code chains
// ---------------------------------------------------------------------------------------------
function bytesFromHex(h) { const out = new Uint8Array(h.length >> 1); for (let i = 0; i < out.length; i++) out[i] = parseInt(h.substr(i * 2, 2), 16); return out; }
function describeBytes(b) {
  const mg = magicOf(b);
  if (mg) return mg;
  let ok = 0; for (const x of b) if ((x >= 0x20 && x < 0x7f) || x === 9 || x === 10 || x === 13) ok++;
  return b.length && ok / b.length > 0.95 ? 'text' : null;
}

function hexDumpHyps(lines) {
  const L = lines.filter(l => l.trim()).slice(0, 4000);
  if (!L.length) return [];
  const FORMATS = [
    ['xxd', /^\s*[0-9a-f]{6,16}:\s+((?:[0-9a-f]{2,4}\s){1,16})/i, 'xxd'],
    ['hexdump -C', /^\s*[0-9a-f]{6,16}\s\s((?:[0-9a-f]{2}\s{1,2}){1,16})\s*\|.*\|?\s*$/i, 'hexdump_c'],
    ['od / hexdump', /^\s*[0-7]{7}\s+((?:[0-9a-f]{4}\s*){1,8})$/i, 'od'],
    ['hex dump', /^\s*(?:0x)?[0-9a-f]{4,16}[:\s]\s*((?:[0-9a-f]{2}\s){4,32})/i, 'auto'],
  ];
  for (const [name, re, fmt] of FORMATS) {
    const hits = L.filter(l => re.test(l)).length;
    if (hits < Math.max(1, Math.ceil(L.length * 0.8))) continue;
    let hex = '';
    for (const l of L.slice(0, 1024)) { const m = re.exec(l); if (m) hex += m[1].replace(/\s+/g, ''); }
    if (fmt === 'od') hex = hex.replace(/(..)(..)/g, '$2$1'); // od -x prints little-endian 16-bit words
    const b = bytesFromHex(hex.slice(0, 131072 - (hex.length % 2)));
    if (b.length < 4) continue;
    const what = describeBytes(b);
    return [H('format', 'hexdump', `Hex dump listing (${name})${what ? ' of ' + (what === 'text' ? 'text' : 'a ' + what) : ''}`, 0.95, { format: name, lines: L.length, bytes: b.length },
      [op('parse_hexdump', { format: fmt })])];
  }
  return [];
}

// C / C# / Python / PowerShell byte arrays and \x shellcode strings
function byteArrayHyps(t) {
  if (t.length > HEAD_CHARS * 4) return [];
  const ox = t.match(/0x[0-9a-fA-F]{2}(?![0-9a-fA-F])/g) || [];
  const bx = t.match(/\\x[0-9a-fA-F]{2}/g) || [];
  const tokens = ox.length >= bx.length ? ox : bx;
  if (tokens.length < 8) return [];
  const covered = tokens.join('').length;
  const nonSpace = t.replace(/[\s,;{}()[\]"'+]/g, '').length;
  if (covered / nonSpace < 0.6) return [];
  const b = Uint8Array.from(tokens.map(x => parseInt(x.slice(2), 16)));
  const decl = /\b(unsigned\s+char|char|byte|BYTE|uint8_t|u8)\b[^=]*\[\s*\d*\s*\]\s*=|\[Byte\[\]\]|new\s+byte\s*\[|^\s*b["']|bytes?\s*\(|bytearray\(/i.exec(t);
  const lang = decl ? (/\[Byte\[\]\]/i.test(decl[0]) ? 'PowerShell byte array' : /^\s*b["']|bytes|bytearray/i.test(decl[0]) ? 'Python bytes literal' : /new\s+byte/i.test(decl[0]) ? 'C# byte array' : 'C byte array') : ox.length >= bx.length ? 'Byte list (0x..)' : 'Escaped byte string (\\x..)';
  const what = describeBytes(b);
  const pattern = ox.length >= bx.length ? '0x([0-9a-fA-F]{2})(?![0-9a-fA-F])' : '\\\\x([0-9a-fA-F]{2})';
  const label = `${lang}, ${b.length} bytes` + (what === 'text' ? ' > text' : what ? ' > ' + what : ' (binary, possibly shellcode)');
  const next = [recipe([{ id: 'regex_extract', params: { pattern, group: 1 } }, 'hex_decode'])];
  if (!what) next.push(op('shellcode_disasm'));
  let preview;
  if (what === 'text') preview = clip(new TextDecoder().decode(b), 80);
  return [H('format', 'byte-array', label, what ? 0.92 : 0.85, { bytes: b.length, ...(preview ? { result: preview } : {}) }, next)];
}

// PHP chr() chains, SQL CHAR() lists, VB Chr() (JS / PowerShell character codes: the deobfuscator)
function charCodeHyps(t) {
  if (t.length > HEAD_CHARS) return [];
  const calls = t.match(/\b(?:chr|char|chrw)\s*\(\s*\d{1,5}(?:\s*,\s*\d{1,5})*\s*\)/gi) || [];
  if (calls.length < 2 && !(calls.length === 1 && /,/.test(calls[0]) && (calls[0].match(/\d+/g) || []).length >= 4)) return [];
  const nums = calls.flatMap(c => c.match(/\d+/g).map(Number));
  if (nums.length < 4 || nums.some(n => n > 0x10ffff)) return [];
  const s = String.fromCodePoint(...nums);
  const lang = /CHAR\s*\(\s*\d+\s*,/i.test(t) || /\bSELECT\b|\bUNION\b|\bCONCAT\b/i.test(t) ? 'SQL CHAR() character codes' : /\.\s*chr\s*\(/i.test(t) || /<\?php|\$\w+\s*=/.test(t) ? 'PHP chr() character codes' : /&\s*chrw?\s*\(/i.test(t) ? 'VBScript Chr() character codes' : 'chr() character codes';
  return [H('script', 'char-codes', `${lang} > text: ${clip(s.replace(/\s+/g, ' '), 50)}`, 0.92, { codes: nums.length, result: clip(s, 120) },
    [recipe([{ id: 'regex_extract', params: { pattern: '(?<=\\b[cC][hH][aA]?[rR][wW]?\\s*\\([\\d,\\s]*)\\d+', group: 0 } }, 'decimal_decode'])])];
}

// ---------------------------------------------------------------------------------------------
// header blocks, log lines, key=value records
// ---------------------------------------------------------------------------------------------
const HTTP_HEADERS = /^(Host|User-Agent|Accept(?:-[A-Za-z]+)?|Content-(?:Type|Length|Encoding|Disposition|Security-Policy)|Connection|Cookie|Set-Cookie|Authorization|Referer|Origin|Cache-Control|Pragma|Server|Date|Location|X-Forwarded-For|X-Real-IP|X-Requested-With|Upgrade|Transfer-Encoding|Strict-Transport-Security|Access-Control-[A-Za-z-]+|ETag|Last-Modified|Vary|Expires|Sec-[A-Za-z-]+|X-Frame-Options|X-Content-Type-Options|WWW-Authenticate|Proxy-Authorization|If-[A-Za-z-]+|Range|Keep-Alive|DNT|Via|X-Powered-By)$/i;
const HEADER_LINE = /^([A-Za-z][A-Za-z0-9-]{0,60}):[ \t]*(\S.*)?$/;

function headerHyps(lines) {
  const L = lines.filter(l => l.trim());
  if (!L.length || L.length > 400) return { hyps: [], headers: false };
  const hdr = L.filter((l, i) => HEADER_LINE.test(l) || (i > 0 && /^[ \t]+\S/.test(l)));
  if (hdr.length / L.length < 0.8 || !HEADER_LINE.test(L[0])) return { hyps: [], headers: false };
  const names = L.map(l => (HEADER_LINE.exec(l) || [])[1]).filter(Boolean);
  const http = names.filter(n => HTTP_HEADERS.test(n)).length;
  const hyps = [];
  if (http >= 2 && http / names.length >= 0.5) hyps.push(H('format', 'http-headers', `HTTP headers (${names.length} lines)`, 0.88, { headers: names.slice(0, 8) }, [op('parse_http_headers')]));
  else if (names.length === 1 && HTTP_HEADERS.test(names[0])) hyps.push(H('format', 'http-headers', `HTTP header (${names[0]})`, 0.85, { header: names[0] }, [op('parse_http_headers')]));
  // one "Word: text" line is as often prose ("Note: ...") as a header: only header-shaped names count
  const headers = names.length >= 2 || (names.length === 1 && (/-/.test(names[0]) || HTTP_HEADERS.test(names[0]) || /^(From|To|Cc|Subject|Received|Return-Path|Message-ID|Reply-To)$/i.test(names[0])));
  return { hyps, headers };
}

const MONTH = '(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)';
function logHyps(lines, more = false) {
  const all = lines.filter(l => l.trim());
  const L = all.slice(0, 2000);
  if (!L.length) return [];
  const share = (re) => L.filter(l => re.test(l)).length / L.length;
  const n = all.length > 1 || more ? ` (${all.length}${more ? '+' : ''} lines)` : '';
  if (share(/^CEF:\d+\|/) >= 0.8) return [H('format', 'log', 'CEF event' + n, 0.95, {}, [op('extract_ips')])];
  if (share(/^LEEF:\d(?:\.\d)?\|/) >= 0.8) return [H('format', 'log', 'LEEF event' + n, 0.95, {}, [op('extract_ips')])];
  if (share(/^\S+ \S+ \S+ \[\d{2}\/[A-Za-z]{3}\/\d{4}:\d{2}:\d{2}:\d{2} [+-]\d{4}\] "(?:[A-Z]+ \S+(?: HTTP\/[\d.]+)?|-)" \d{3} (?:\d+|-)/) >= 0.8) return [H('format', 'log', 'Web server access log' + n, 0.95, {}, [op('extract_urls'), op('extract_ips')])];
  if (share(new RegExp(`^(?:<\\d{1,3}>\\d?\\s?)?(?:${MONTH} {1,2}\\d{1,2} \\d{2}:\\d{2}:\\d{2}|\\d{4}-\\d{2}-\\d{2}T\\d{2}:\\d{2}:\\d{2}\\S*) \\S+ [\\w./-]+(?:\\[\\d+\\])?:`)) >= 0.8) return [H('format', 'log', 'Syslog line' + n, 0.93, {}, [op('extract_ips')])];
  if (share(/^\d{10}\.\d{3}\s+\d+\s+\S+\s+[A-Z_]+\/\d{3}\s+\d+\s+[A-Z]+\s+\S+/) >= 0.8) return [H('format', 'log', 'Proxy access log' + n, 0.93, {}, [op('extract_urls'), op('extract_ips')])];
  // key=value records (firewall / EDR / auditd style): three or more pairs per line
  if (share(/(?:^|\s)[A-Za-z_][\w.-]{0,40}=(?:"[^"]*"|'[^']*'|\S+)(?:\s+[A-Za-z_][\w.-]{0,40}=(?:"[^"]*"|'[^']*'|\S*)){2,}/) >= 0.8) return [H('format', 'log', 'key=value log record' + n, 0.8, {}, [op('extract_ips')])];
  return [];
}

// ---------------------------------------------------------------------------------------------
// command lines and scripts
// ---------------------------------------------------------------------------------------------
const EXECUTABLES = /^(?:"?(?:[A-Za-z]:)?[^"\s]*[\\/])?"?(powershell|pwsh|cmd|certutil|bitsadmin|mshta|rundll32|regsvr32|wmic|schtasks|reg|net1?|netsh|sc|vssadmin|wevtutil|bcdedit|msiexec|wscript|cscript|forfiles|cmstp|installutil|regasm|regsvcs|msbuild|odbcconf|mavinject|esentutl|expand|extrac32|findstr|hh|ieexec|makecab|replace|ntdsutil|nltest|dsquery|whoami|tasklist|taskkill|systeminfo|nslookup|ping|curl|wget|bash|sh|zsh|python[23]?|perl|ruby|php|node|nc|ncat|netcat|socat|chmod|chown|base64|xxd|openssl|ssh|scp|nohup|crontab|sudo|echo|printf|eval|iex|invoke-expression|start-process|invoke-webrequest|iwr|mkfifo|telnet|tftp|ftp|psexec|psexec64|at|tar|unzip|7z|rar|java|javaw|osascript|launchctl)(?:\.exe)?"?(?=\s|$)/i;
const FLAG = /(?:^|\s)(?:--?[A-Za-z][\w-]*|\/[A-Za-z?]{1,12})(?=\s|=|:|$)/g;

function commandKind(t) {
  const first = t.split(/\r?\n/)[0];
  for (const [re, type] of LAUNCHERS) if (re.test(first)) return { type, exe: (first.match(EXECUTABLES) || [])[1] };
  const m = EXECUTABLES.exec(first.trim());
  const flags = (first.match(FLAG) || []).length;
  const pipes = /\|\s*(?:ba|z)?sh\b|\|\s*base64\s+-{1,2}d|\|\s*iex\b|&&|\|\|/i.test(first);
  const argSyntax = flags >= 1 || pipes || /\s(?:https?:\/\/|\S+\.(?:exe|dll|ps1|bat|vbs|js|sh|hta|py|txt|zip)\b)|["'>$%\\]|\s\d{1,3}(?:\.\d{1,3}){3}\b/i.test(first);
  // tool names that are also English words ("ping me", "echo the results", "python is great") need command syntax
  if (m && !argSyntax && /^(echo|ping|at|net1?|sc|reg|expand|replace|hh|eval|sudo|node|java|javaw|tar|ftp|telnet|php|ruby|perl|python[23]?|sh|bash|zsh|printf|ssh|scp|expand|play|cat|start-process|iex)$/i.test(m[1])) return null;
  if (m && (argSyntax || first.trim().split(/\s+/).length >= 2)) {
    // a sentence that happens to start with "echo" / "ping" / "at": needs command syntax, not prose
    const words = first.trim().split(/\s+/);
    if (!flags && !pipes && words.length > 6 && words.filter(w => /^[A-Za-z]+[,.]?$/.test(w)).length / words.length > 0.8) return null;
    const exe = m[1].toLowerCase();
    return { type: /^(iex|invoke-expression|start-process|invoke-webrequest|iwr)$/.test(exe) ? `PowerShell command line (${exe})` : `Command line (${exe})`, exe };
  }
  if (pipes && flags >= 1) return { type: 'Shell command line', exe: null };
  return null;
}

async function scriptHyps(text, t, lines) {
  const out = [];
  let container = null;
  const cmd = lines.length <= 3 ? commandKind(t) : null;
  if (cmd) {
    container = /PowerShell/.test(cmd.type) ? 'PowerShell command line' : 'Command line';
    const hasUrl = /\b(?:https?|ftp):\/\/\S/i.test(t);
    out.push(H('script', 'command-line', cmd.type, 0.88, { executable: cmd.exe },
      [view('binary', { inputFormat: 'Text' }), ...(hasUrl ? [op('extract_urls')] : [])]));
  } else {
    // the Files view's own text / script identification
    try {
      const { identifyFile } = await import('../../binary/fileIdentify.js');
      const f = identifyFile(TE.encode(text.slice(0, HEAD_CHARS)));
      if (f && (f.family === 'script' || f.id === 'vbe_jse')) {
        const p = f.confidence === 'high' ? 0.9 : f.confidence === 'medium' ? 0.8 : 0.5;
        const vbe = f.id === 'vbe_jse';
        container = vbe ? null : f.type.replace(/ source$/, ' script');
        out.push(H('script', f.id, (p < 0.6 ? 'Possibly ' : '') + f.type, p, { how: f.how }, vbe ? [op('vbe_decode')] : [view('binary', { inputFormat: 'Text' })]));
      }
    } catch { /* identification unavailable */ }
  }
  // static deobfuscation (character codes, -f format operator, concatenation, inline Base64, ...)
  if (t.length <= HEAD_CHARS * 4 && /[\[(`^+'"&]/.test(t)) {
    let L = [];
    try { L = deobfuscateLayers(t); } catch { L = []; }
    if (L.length) {
      const fin = L[L.length - 1].text;
      // backticks / carets count as obfuscation only inside words (I`E`X, p^o^w^e^r), not around Markdown code spans
      const midWord = (t.match(/\w[`^]\w/g) || []).length;
      const kinds = [...new Set(L.flatMap(x => x.kind.split(', ')))].filter(k => k !== 'escape characters' || (L.length === 1 && midWord >= 3));
      // only a change that reveals content counts (not a single removed caret)
      const gain = t.length - fin.length;
      if (kinds.length && (gain > 8 || kinds.some(k => /character codes|Base64|format operator|reversed|environment/.test(k)))) {
        const ps = /\[char|-join|-f\s|\$\w|IEX|Invoke-/i.test(t);
        const js = /fromCharCode|\beval\s*\(|atob\s*\(/.test(t);
        const lang = ps ? 'PowerShell' : js ? 'JavaScript' : /\bChrW?\s*\(|\bExecute\b/i.test(t) ? 'VBScript' : 'Script';
        const next = [];
        if (kinds.includes('character codes') && ps && /\[char\[\]\]/i.test(t)) next.push(op('ps_char_array_decode'));
        else if (kinds.includes('character codes') && js) next.push(op('js_fromcharcode_decode'));
        next.push(view('binary', { inputFormat: 'Text' }));
        out.push(H('script', 'deobfuscation', `${lang} obfuscation (${kinds.join(', ')}) > ${clip(fin.replace(/\s+/g, ' '), 60)}`, 0.92, { transforms: kinds, result: clip(fin, 160) }, next));
      }
    }
  }
  return { hyps: out, container };
}

// ---------------------------------------------------------------------------------------------
// values embedded in text (command lines, scripts, log lines, JSON fields)
// ---------------------------------------------------------------------------------------------
const B64_RUN = /[A-Za-z0-9+/]{16,}={0,2}/g;
const B64URL_RUN = /[A-Za-z0-9_-]{22,}/g;
const HEX_RUN = /(?:[0-9a-fA-F]{2}){10,}/g;

function runs(text, re) { const out = []; re.lastIndex = 0; let m; while ((m = re.exec(text)) && out.length < 400) out.push({ v: m[0], at: m.index }); return out; }
function mixed(v) { return /[a-z]/.test(v) && /[A-Z]/.test(v) && /[0-9+/=_-]/.test(v); }

/**
 * Embedded encoded tokens: the longest plausible Base64 / Base64URL / hex runs, each walked by
 * the layer head. walk(token) -> identifyLayers result. Returns hypotheses (best first).
 */
export async function embeddedHyps(text, container, walk, budgetMs = 40) {
  const t0 = Date.now();
  const src = text.slice(0, 262144);
  const b64 = runs(src, B64_RUN).filter(r => mixed(r.v) && !/^[A-Za-z]+$/.test(r.v)).map(r => ({ ...r, cls: 'b64' }));
  const b64u = runs(src, B64URL_RUN).filter(r => /[-_]/.test(r.v) && mixed(r.v)).map(r => ({ ...r, cls: 'b64url' }));
  const hex = runs(src, HEX_RUN).filter(r => /[0-9]/.test(r.v)).map(r => ({ ...r, cls: 'hex' }));
  const cands = [...b64, ...b64u, ...hex].sort((a, b) => b.v.length - a.v.length).slice(0, 4);
  const out = [];
  for (const c of cands) {
    if (Date.now() - t0 > budgetMs) break;
    if (c.v.length >= src.trim().length - 2) continue; // the whole input: the layer head's job
    let r = null;
    try { r = await walk(c.v); } catch { r = null; }
    if (!r || !r.accepted) continue;
    const fin = r.final;
    const good = fin.score >= 0.6 && !/^(short text|encoded-looking)/.test(fin.kind);
    if (!good) continue;
    const chain = r.chain.map(s => s.label).join(' > ');
    const CLASS = { b64: 'A-Za-z0-9+/', b64url: 'A-Za-z0-9_-', hex: '0-9a-fA-F' }[c.cls];
    const same = c.cls === 'b64' ? b64 : c.cls === 'b64url' ? b64u : hex;
    const other = Math.max(0, ...same.filter(x => x !== c && x.at !== c.at).map(x => x.v.length));
    const tail = c.cls === 'b64' ? '={0,2}' : '';
    const pattern = other < c.v.length ? `[${CLASS}]{${Math.max(16, other + 1)},}${tail}` : `${reEsc(c.v.slice(0, 24))}[${CLASS}]*${tail}`;
    // a decoded script, command or executable is the finding: it ranks above the container's own format
    const payload = /PowerShell|code|command|script|executable|archive|ELF|Mach-O|user:password/i.test(fin.kind);
    out.push(H('embedded', 'embedded-encoding', `${container || 'Text'} with embedded ${chain} > ${fin.kind}`, payload ? 0.96 : fin.score >= 0.85 ? 0.93 : 0.9,
      { container: container || 'text', extracted: clip(c.v, 100), length: c.v.length, steps: r.chain.map(s => ({ op: s.op, result: s.kind })), result: fin.preview },
      [recipe([{ id: 'regex_extract', params: { pattern, group: 0 } }, ...chainOps(r.chain)])]));
    break;
  }
  return out;
}

// ---------------------------------------------------------------------------------------------
// classical-cipher gate
// ---------------------------------------------------------------------------------------------
// The classical classifier speaks only when the input plausibly IS a cipher text:
//   1. hard stops (any one): a `Header-Name: value` first line, two or more `; attr` /
//      `; key=value` attributes, a scheme (`://`), a defanged scheme, an executable /
//      launcher at the start of a line, hidden Unicode payload characters, code punctuation
//      density above 6% of non-space characters ({ } [ ] ( ) < > = $ | & ` \ and ;
//      outside prose), or a recognised artefact / format / script hypothesis at >= 0.8.
//   2. word shape: whitespace tokens with surrounding punctuation stripped must be letter
//      words (apostrophes / hyphens inside allowed) or plain numbers; tokens with flag
//      syntax (-x, --long, /c), key=value, paths, e-mail / host shapes or mixed letters and
//      digits are "syntax" tokens (names such as MD5, IPv4, Win10 count as words). Syntax
//      tokens may be at most max(1, 10%) of all tokens (none below 6 tokens), and at least
//      85% of tokens must be words.
//   4. non-Latin scripts (Cyrillic, Greek, CJK, Arabic, ...): the classifier models English
//      and Polish letter statistics only; index.js reports such text without a cipher verdict.
//   3. one unbroken letter run (no spaces) passes when it is letters only.
// Numeric and glyph ciphers (homophonic numbers, Polybius digits, symbol alphabets) keep
// their own path in index.js and only need to pass the hard stops (ctx.glyphs, which also
// skips the punctuation-density stop: symbol alphabets are punctuation).
export function classicalGate(text, ctx = {}) {
  const t = String(text || '').trim();
  if (!t) return { ok: false, why: 'empty' };
  const first = t.split(/\r?\n/)[0];
  const toks = t.split(/\s+/).filter(Boolean);
  if (ctx.hidden) return { ok: false, why: 'hidden Unicode characters' };
  if (ctx.structured) return { ok: false, why: 'recognised structure' };
  const hdrLines = t.split(/\r?\n/).slice(0, 50).filter(l => HEADER_LINE.test(l)).length;
  const hm = HEADER_LINE.exec(first);
  if (hm && (/-/.test(hm[1]) || HTTP_HEADERS.test(hm[1]) || /^(From|To|Cc|Subject|Received|Return-Path|Message-ID|Reply-To)$/i.test(hm[1]) || hdrLines >= 2)) return { ok: false, why: 'header line' };
  if ((t.match(/;\s*[A-Za-z][\w-]*(?:=|\s*;|\s*$)/g) || []).length >= 2) return { ok: false, why: 'attribute list' };
  if (/[a-z][a-z0-9+.-]*:\/\/|hxxps?|\[:\/\/\]|\[\.\]/i.test(t)) return { ok: false, why: 'URL syntax' };
  if (t.split(/\r?\n/).slice(0, 20).some(l => EXECUTABLES.test(l.trim()) && ((l.match(FLAG) || []).length || /[|&;<>]/.test(l)))) return { ok: false, why: 'command syntax' };
  if ((t.match(/(?:^|[^\p{L}])[A-Za-z_][\w.]*\s*\(/gu) || []).length >= 2 && /[()]/.test(t) && /\w\(|\w\.\w+\(/.test(t)) return { ok: false, why: 'function-call syntax' };
  const ns = t.replace(/\s+/g, '');
  const code = (ns.match(/[{}[\]()<>=$|&`\\]/g) || []).length;
  if (ns.length >= 12 && code / ns.length > 0.06 && !ctx.glyphs) return { ok: false, why: 'code punctuation' };
  if (ctx.glyphs) return { ok: true };
  if (toks.length === 1) return /^\p{L}+$/u.test(toks[0]) ? { ok: true } : { ok: false, why: 'single non-letter token' };
  let words = 0, syntax = 0;
  for (const raw of toks) {
    const w = raw.replace(/^[("'\u201E\u201C\u201A\u2018\u00AB\u00BB[\u2014\u2013-]+|[)"'\u201D\u2019\u00BB\u00AB\],.;:!?\u2026\u2014\u2013-]+$/gu, '');
    if (!w) { words++; continue; }
    // letter words, numbers, and names with a short digit suffix (MD5, SHA256, IPv4, Win10, x64)
    if (/^\p{L}+(?:['’-]\p{L}+)*$/u.test(w) || /^\d+(?:[.,:/]\d+)*$/.test(w) || /^\p{L}{1,8}\d{1,3}$/u.test(w)) { words++; continue; }
    if (/^--?[A-Za-z]|^\/[A-Za-z?]{1,12}$|=|[\\/]|@|^\w+\.\w{2,4}$|\p{L}\d|\d\p{L}/u.test(w)) syntax++;
  }
  const n = toks.length;
  if (syntax > (n < 6 ? 0 : Math.max(1, Math.floor(n * 0.1)))) return { ok: false, why: 'flag / path / key=value tokens' };
  if (words / n < 0.85) return { ok: false, why: 'not word-like groups' };
  return { ok: true };
}

// ---------------------------------------------------------------------------------------------
// entry
// ---------------------------------------------------------------------------------------------
/**
 * identifyArtifacts(text, { ops }) -> { hyps, container, hidden, structured }
 *   container: 'Command line' | 'PowerShell script' | ... (for embedded-value labels) or null
 *   hidden: invisible-Unicode payload found; structured: a confident artefact / format / script
 */
export async function identifyArtifacts(text, opts = {}) {
  const ops = opts.ops || new Set();
  // the analysed head ends on a line break, so a cut never leaves half an indicator behind
  let head = text.length > HEAD_CHARS * 4 ? text.slice(0, HEAD_CHARS * 4) : text;
  if (head.length < text.length && head.lastIndexOf('\n') > head.length / 2) head = head.slice(0, head.lastIndexOf('\n'));
  const t = head.trim();
  const lines = t.split(/\r?\n/);
  const hyps = [];
  const uni = hiddenUnicode(head);
  hyps.push(...uni);
  // hidden payloads and lookalike domains are the finding: the visible text being "plain" is not
  const hidden = uni.some(h => (h.family !== 'confusables' && h.family !== 'bidi' && h.p >= 0.85) || /^Lookalike domain/.test(h.label));
  const single = lines.length === 1 && t.length <= 4096;
  if (single && t.length <= 64) hyps.push(...timestampHyps(t));
  if (single && !/\s/.test(t)) hyps.push(...uuidHyps(t));
  if (single && t.length <= 2048) {
    hyps.push(...shapeHyps(t, t.replace(/\s+/g, '')));
    if (!/\s/.test(t)) { const ld = labelledDigestHyps(t); hyps.push(...(ld.length ? ld : credentialHyps(t, ops))); }
  }
  const more = head.length < text.length || lines.length > 20000;
  if (!hyps.some(h => h.p >= 0.9)) hyps.push(...await indicatorHyps(t, lines.length > 20000 ? lines.slice(0, 20000) : lines, more));
  if (!hyps.some(h => h.p >= 0.9)) hyps.push(...hexDumpHyps(lines));
  if (!hyps.some(h => h.p >= 0.9) && /=hex|^\s*(?:Windows Registry Editor|REGEDIT4|\[HKEY_)/im.test(t)) hyps.push(...regHyps(t, lines));
  const hdr = headerHyps(lines);
  hyps.push(...hdr.hyps);
  if (!hyps.some(h => h.p >= 0.9)) hyps.push(...logHyps(lines, more));
  let container = null;
  if (!hyps.some(h => h.p >= 0.9) && !hdr.headers) {
    hyps.push(...byteArrayHyps(t), ...charCodeHyps(t));
    const sc = await scriptHyps(head, t, lines);
    hyps.push(...sc.hyps);
    container = sc.container;
  }
  if (!container) {
    if (hyps.some(h => h.family === 'log')) container = 'Log line';
    else if (hdr.headers) container = 'Header';
    else if (/^\s*[[{]/.test(t)) container = 'JSON';
  }
  const structured = hdr.headers || hyps.some(h => h.p != null && h.p >= 0.8 && h.head !== 'unicode');
  return { hyps, container, hidden, structured };
}
