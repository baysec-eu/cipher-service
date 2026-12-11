/**
 * Indicator-of-compromise extraction from the printable strings (ASCII and
 * UTF-16LE) of any file: network indicators, file system and registry
 * artefacts, cryptocurrency wallets, credentials / tokens, encoded blobs and
 * suspicious command lines. Every indicator carries category, value,
 * confidence, tags and every occurrence (offset + encoding).
 */

import { sha256 } from '@noble/hashes/sha2.js';
import { keccak_256, sha3_256 } from '@noble/hashes/sha3.js';
import { toBytes, hex } from './binUtils.js';
import { parsePE } from './peParser.js';
import { isWhitespaceCode, trimEndChars } from '../util/trimEnd.js';

// ---------------------------------------------------------------------------
// string extraction with offsets (no caps)
// ---------------------------------------------------------------------------
const isTextByte = (c) => (c >= 0x20 && c <= 0x7e) || c === 0x09 || c === 0x0a || c === 0x0d;

/**
 * Extract printable runs. Tab / CR / LF are kept inside a run so multi-line
 * text (PEM blocks, scripts) stays together.
 * @returns {Array<{ text: string, offset: number, encoding: 'ascii'|'utf16le' }>}
 */
// Small chunks: a large argument list to fromCharCode.apply overflows the call stack in a worker.
function charsToString(chars) {
  if (chars.length <= 8192) return String.fromCharCode.apply(null, chars);
  const parts = [];
  for (let i = 0; i < chars.length; i += 8192) parts.push(String.fromCharCode.apply(null, chars.slice(i, i + 8192)));
  return parts.join('');
}

export function extractStringsWithOffsets(bytes, minLen = 4) {
  const out = [];
  const n = bytes.length;
  let start = -1;
  let chars = [];
  const flush = (enc) => {
    if (chars.length >= minLen) {
      const t = charsToString(chars);
      if (t.trim().length >= minLen) out.push({ text: t, offset: start, encoding: enc });
    }
    chars = []; start = -1;
  };
  for (let i = 0; i < n; i++) {
    const c = bytes[i];
    if (isTextByte(c)) { if (start < 0) start = i; chars.push(c); } else flush('ascii');
  }
  flush('ascii');
  // UTF-16LE: printable byte followed by NUL, scanned at both alignments
  for (let align = 0; align < 2; align++) {
    for (let i = align; i + 1 < n; i += 2) {
      const c = bytes[i];
      if (bytes[i + 1] === 0 && isTextByte(c)) { if (start < 0) start = i; chars.push(c); } else flush('utf16le');
    }
    flush('utf16le');
  }
  return out;
}

// ---------------------------------------------------------------------------
// TLD allowlist (public-suffix style: all ccTLDs + common generic TLDs)
// ---------------------------------------------------------------------------
const CC_TLDS = ('ac ad ae af ag ai al am ao aq ar as at au aw ax az ba bb bd be bf bg bh bi bj bm bn bo br bs bt bw by bz ' +
  'ca cc cd cf cg ch ci ck cl cm cn co cr cu cv cw cx cy cz de dj dk dm do dz ec ee eg er es et eu fi fj fk fm fo fr ' +
  'ga gd ge gf gg gh gi gl gm gn gp gq gr gs gt gu gw gy hk hm hn hr ht hu id ie il im in io iq ir is it je jm jo jp ' +
  'ke kg kh ki km kn kp kr kw ky kz la lb lc li lk lr ls lt lu lv ly ma mc md me mg mh mk ml mm mn mo mp mq mr ms mt ' +
  'mu mv mw mx my mz na nc ne nf ng ni nl no np nr nu nz om pa pe pf pg ph pk pl pm pn pr ps pt pw py qa re ro rs ru ' +
  'rw sa sb sc sd se sg sh si sk sl sm sn so sr ss st su sv sx sy sz tc td tf tg th tj tk tl tm tn to tr tt tv tw tz ' +
  'ua ug uk us uy uz va vc ve vg vi vn vu wf ws ye yt za zm zw').split(' ');
const G_TLDS = ('com net org info biz gov edu mil int arpa aero asia cat coop jobs mobi museum name pro tel travel xxx post ' +
  'app dev page xyz top site online club shop store tech cloud space website live life world today news blog email link ' +
  'click download host services support network digital solutions agency company center group global media one zone fun ' +
  'icu buzz cyou cfd sbs rest monster bond lol win bid loan work date racing review stream science party trade webcam men ' +
  'accountant faith cricket gdn kim ooo vip wang ltd best uno ink red blue pink black art design studio photo pics ' +
  'pictures plus run inc business finance financial bank money cash capital fund pay express ventures systems software ' +
  'codes computer domains hosting server mail chat social game games bet casino poker porn sex adult dating love gift ' +
  'gifts tips guru expert academy school university college education institute tools tube video audio music movie ' +
  'film radio fm press report wiki moe locker mom quest beauty hair skin makeup boutique fashion clothing shoes jewelry ' +
  'watch cam cyou ga observer onl rocks ninja team city town country land estate house homes property realty rentals ' +
  'reviews blackfriday deals sale discount coupons cheap promo bargains top zip mov foo google amazon microsoft apple ' +
  'windows azure office aws youtube gmail yahoo bing xbox skype play android chrome firefox mozilla ovh cloudflare ' +
  'run tokyo london berlin paris moscow nyc wtf fail sucks fyi lgbt gay global africa asia lat pub bar cafe pizza ' +
  'restaurant kitchen recipes wine beer vodka coffee tea health care clinic doctor dental hospital pharmacy fit fitness ' +
  'yoga run bike cars car auto autos motorcycles energy solar green eco earth farm garden flowers pet pets dog vet ' +
  'church faith bible charity foundation gives ngo ong org contact help how support legal law lawyer attorney ' +
  'consulting management marketing partners properties security protection insure insurance tax taxi limo tours ' +
  'travel vacations holiday cruises flights hotel hotels camp surf golf tennis soccer football hockey basketball ' +
  'baseball rugby racing horse fish fishing hunt ski bio dna lab science technology engineer engineering industries ' +
  'enterprises international holdings llc corp limited sarl gmbh srl spa nl associates direct exchange market markets ' +
  'trading broker forex crypto bitcoin nft dao').split(' ');
const TLDS = new Set([...CC_TLDS, ...G_TLDS]);
// TLDs that are also common file extensions / English words: 2-label names with these are treated as file names
const EXT_LIKE = new Set(('py sh so rs md pl ps pm ml ai mk am in as do mo sc cf ac bz tk cx ws st im zip mov app run inc ' +
  'pro cc ms co to is it id me be at us no go gs bin gd ge cd cs hr ls pt ro sa si sk sy tr tv uz la ma mp ne nu tf ' +
  'ag ar ax cl cm cr cv cy dm dj ee es fi ga gl gr gy hm ht il io jo ki kr lc li lu lv mg mh mn mr mu mw mz nf ng np ' +
  'nr pe pg ph pk pn pr pw re rw sb sd sg sl sm sn sr sv sx sz td tg th tj tl tm tn tt tw tz ug va vc ve vg vi vn vu ' +
  'wf ye yt za zm zw page link data text one win foo fun').split(' '));
// generic TLDs that also appear as plain words in code symbols are accepted outside URLs only with 3+ labels
const STRONG_TLDS = new Set('com net org info biz gov edu mil int io co me xyz top online site club shop store tech cloud app dev live icu buzz pw ws onion'.split(' '));
const CODE_ROOTS = new Set(('itab textproto http net io bufio flate gzip zlib tls x509 json xml http2 httptrace mime multipart url user filepath slices maps cmp iter unsafe runtime reflect sync internal fmt os strings strconv bytes unicode errors math time syscall type go main map std core ' +
  'alloc system microsoft java javax android kotlin sun jdk google golang encoding crypto bufio context sort container hash regexp path ' +
  'this self super base window document console module exports require process object array string number boolean').split(' '));
const FILE_COM = new Set(['command', 'edit', 'more', 'mode', 'tree', 'format', 'choice', 'debug', 'win', 'chcp', 'diskcopy', 'keyb', 'graftabl', 'sys', 'cmd', 'kernel32', 'ntdll', 'user32']);

// ---------------------------------------------------------------------------
// validators
// ---------------------------------------------------------------------------
const B58 = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
const B58MAP = new Int16Array(128).fill(-1);
for (let i = 0; i < B58.length; i++) B58MAP[B58.charCodeAt(i)] = i;

function base58Decode(s) {
  let n = 0n;
  for (const c of s) { const v = B58MAP[c.charCodeAt(0)]; if (v < 0) return null; n = n * 58n + BigInt(v); }
  const bytes = [];
  while (n > 0n) { bytes.unshift(Number(n & 0xffn)); n >>= 8n; }
  for (const c of s) { if (c === '1') bytes.unshift(0); else break; }
  return Uint8Array.from(bytes);
}
export function validBase58Check(s) {
  const b = base58Decode(s);
  if (!b || b.length < 5) return null;
  const payload = b.subarray(0, b.length - 4);
  const chk = sha256(sha256(payload));
  for (let i = 0; i < 4; i++) if (chk[i] !== b[b.length - 4 + i]) return null;
  return payload;
}

const BECH = 'qpzry9x8gf2tvdw0s3jn54khce6mua7l';
function bechPolymod(values) {
  const G = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];
  let chk = 1;
  for (const v of values) {
    const b = chk >>> 25;
    chk = ((chk & 0x1ffffff) << 5) ^ v;
    for (let i = 0; i < 5; i++) if ((b >>> i) & 1) chk ^= G[i];
  }
  return chk >>> 0;
}
/** Validate a bech32 / bech32m segwit address. Returns 'bech32' | 'bech32m' | null. */
export function validBech32(addr) {
  if (addr !== addr.toLowerCase() && addr !== addr.toUpperCase()) return null;
  const s = addr.toLowerCase();
  const pos = s.lastIndexOf('1');
  if (pos < 1 || pos + 7 > s.length || s.length > 90) return null;
  const hrp = s.slice(0, pos);
  const data = [];
  for (const c of s.slice(pos + 1)) { const v = BECH.indexOf(c); if (v < 0) return null; data.push(v); }
  const exp = [];
  for (const c of hrp) exp.push(c.charCodeAt(0) >> 5);
  exp.push(0);
  for (const c of hrp) exp.push(c.charCodeAt(0) & 31);
  const pm = bechPolymod([...exp, ...data]);
  const variant = pm === 1 ? 'bech32' : pm === 0x2bc830a3 ? 'bech32m' : null;
  if (!variant) return null;
  const ver = data[0];
  if (ver > 16) return null;
  if ((ver === 0) !== (variant === 'bech32')) return null;
  return variant;
}

/** EIP-55 mixed-case checksum: 'valid' | 'invalid' | 'no-checksum' (single case). */
export function eip55Status(addr) {
  const h = addr.slice(2);
  if (h === h.toLowerCase() || h === h.toUpperCase()) return 'no-checksum';
  const digest = keccak_256(new TextEncoder().encode(h.toLowerCase()));
  for (let i = 0; i < 40; i++) {
    const c = h[i];
    if (!/[a-f]/i.test(c)) continue;
    const nib = (digest[i >> 1] >> (i % 2 ? 0 : 4)) & 0xf;
    if ((nib >= 8) !== (c === c.toUpperCase())) return 'invalid';
  }
  return 'valid';
}

// Monero base58: 8-byte blocks encoded as 11 characters, final partial block mapped by size
const XMR_BLOCK = [0, 2, 3, 5, 6, 7, 9, 10, 11];
export function validMonero(s) {
  if (s.length !== 95 && s.length !== 106) return false;
  const out = [];
  for (let i = 0; i < s.length; i += 11) {
    const blk = s.slice(i, i + 11);
    const size = XMR_BLOCK.indexOf(blk.length);
    if (size < 0) return false;
    let n = 0n;
    for (const c of blk) { const v = B58MAP[c.charCodeAt(0)]; if (v < 0) return false; n = n * 58n + BigInt(v); }
    if (n >= 1n << BigInt(8 * size)) return false;
    for (let k = size - 1; k >= 0; k--) out.push(Number((n >> BigInt(8 * k)) & 0xffn));
  }
  const data = Uint8Array.from(out);
  const body = data.subarray(0, data.length - 4);
  const h = keccak_256(body);
  for (let i = 0; i < 4; i++) if (h[i] !== data[data.length - 4 + i]) return false;
  return true;
}

const B32 = 'abcdefghijklmnopqrstuvwxyz234567';
export function validOnionV3(label) {
  const s = label.toLowerCase();
  if (s.length !== 56) return false;
  let acc = 0n;
  for (const c of s) { const v = B32.indexOf(c); if (v < 0) return false; acc = (acc << 5n) | BigInt(v); }
  const bytes = new Uint8Array(35);
  for (let i = 34; i >= 0; i--) { bytes[i] = Number(acc & 0xffn); acc >>= 8n; }
  if (bytes[34] !== 3) return false;
  const pre = new TextEncoder().encode('.onion checksum');
  const buf = new Uint8Array(pre.length + 33);
  buf.set(pre); buf.set(bytes.subarray(0, 32), pre.length); buf[pre.length + 32] = 3;
  const h = sha3_256(buf);
  return h[0] === bytes[32] && h[1] === bytes[33];
}

// IPv4 classification; returns null for invalid / nonsense
export function classifyIPv4(s) {
  const parts = s.split('.');
  if (parts.length !== 4) return null;
  const o = [];
  for (const p of parts) {
    if (!/^\d{1,3}$/.test(p)) return null;
    if (p.length > 1 && p[0] === '0') return null; // leading zeros: version strings / octal ambiguity
    const v = +p;
    if (v > 255) return null;
    o.push(v);
  }
  if (o[0] === 0) return null;
  if (o[0] >= 240) return o.join('.') === '255.255.255.255' ? { scope: 'broadcast', o } : null;
  let scope = 'public';
  if (o[0] === 10 || (o[0] === 172 && o[1] >= 16 && o[1] <= 31) || (o[0] === 192 && o[1] === 168)) scope = 'private';
  else if (o[0] === 127) scope = 'loopback';
  else if (o[0] === 169 && o[1] === 254) scope = 'link-local';
  else if (o[0] === 100 && o[1] >= 64 && o[1] <= 127) scope = 'carrier-grade NAT';
  else if (o[0] >= 224 && o[0] <= 239) scope = 'multicast';
  else if ((o[0] === 192 && o[1] === 0 && o[2] === 2) || (o[0] === 198 && o[1] === 51 && o[2] === 100) || (o[0] === 203 && o[1] === 0 && o[2] === 113)) scope = 'documentation';
  else if (o[0] === 198 && (o[1] === 18 || o[1] === 19)) scope = 'benchmark';
  return { scope, o };
}

export function validIPv6(s) {
  if (s.length < 3 || s.length > 45) return false;
  let addr = s;
  let v4 = null;
  const lastColon = addr.lastIndexOf(':');
  if (addr.slice(lastColon + 1).includes('.')) { v4 = addr.slice(lastColon + 1); addr = addr.slice(0, lastColon + 1) + '0:0'; if (!classifyIPv4(v4) && v4 !== '0.0.0.0') return false; }
  const dbl = addr.split('::');
  if (dbl.length > 2) return false;
  const grp = (x) => (x === '' ? [] : x.split(':'));
  const head = grp(dbl[0]), tail = dbl.length === 2 ? grp(dbl[1]) : [];
  const all = [...head, ...tail];
  if (all.some((g) => !/^[0-9a-fA-F]{1,4}$/.test(g))) return false;
  if (dbl.length === 1) return all.length === 8;
  return all.length <= 7;
}

// ---------------------------------------------------------------------------
// extraction
// ---------------------------------------------------------------------------
const RE = {
  // http(s) / ftp(s) / ws(s) also without a word boundary: unterminated strings glue them to the previous text ("statehttp://")
  url: /(?:(?:https?|ftps?|wss?)|\b(?:file|smb|ldaps?|tcp|udp|rtsp|gopher|tftp)):\/\/[^\s"'<>`{}|\\^]{2,}/gi,
  ipv4: /(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?!\.?\d|[A-Za-z_])(?::(\d{1,5})(?!\d))?/g,
  ipv6: /(?<![\w:.])(?:[0-9a-fA-F]{0,4}:){2,7}(?:[0-9a-fA-F]{1,4}|(?:\d{1,3}\.){3}\d{1,3})?(?![\w:])/g,
  domain: /(?<![\w.@-])(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,24}(?![\w-]|\.[a-zA-Z0-9])/g,
  email: /(?<![\w.%+-])[A-Za-z0-9._%+-]{1,64}@(?:[A-Za-z0-9-]{1,63}\.)+[A-Za-z]{2,24}(?![\w-])/g,
  winPath: /(?<![\w])(?:[a-zA-Z]:\\|\\\\\?\\[a-zA-Z]:\\|%[A-Za-z_()]{2,30}%\\)[^\0\r\n<>"|?*\t]{1,400}/g,
  unc: /(?<![\\\w])\\\\(?![.?]\\)[A-Za-z0-9._$%-]{2,64}\\[A-Za-z0-9$_%.-][^\0\r\n<>"|?*\t]{0,400}/g,
  unixPath: /(?<![\w.~:/\\-])\/(?:[A-Za-z0-9._@+%~-]{1,128}\/){1,40}[A-Za-z0-9._@+%~-]{0,128}/g,
  registry: /\b(?:HKEY_LOCAL_MACHINE|HKEY_CURRENT_USER|HKEY_CLASSES_ROOT|HKEY_USERS|HKEY_CURRENT_CONFIG|HKLM|HKCU|HKCR|HKU|HKCC)(?::?\\[^\0\r\n"<>|\t]{0,400})?|\b(?:SOFTWARE|SYSTEM)\\(?:Microsoft|CurrentControlSet|ControlSet\d{3}|Wow6432Node|Classes|Policies)\\[^\0\r\n"<>|\t]{0,400}/gi,
  pipe: /\\\\(?:\.|[A-Za-z0-9._%{}-]{1,64})\\pipe\\[A-Za-z0-9._%{}#$@\\-]{1,200}/gi,
  mutex: /(?<![\w\\])(?:Global|Local|Session\\\d+)\\[A-Za-z0-9 _.{}#@$%-]{3,200}/g,
  userAgent: /\b(?:Mozilla\/\d\.\d \([^)\r\n]{3,200}\)[^\r\n"]{0,200}|(?:curl|Wget|python-requests|Python-urllib|Go-http-client|okhttp|libwww-perl|Java|WinHTTP|WinInet|Microsoft-CryptoAPI|AutoIt|NSIS_Inetc)\/[\d.]+[^\r\n"]{0,100})/g,
  onion: /\b(?:[a-z2-7]{56}|[a-z2-7]{16})\.onion\b/gi,
  btc58: /(?<![A-Za-z0-9])[13][1-9A-HJ-NP-Za-km-z]{25,34}(?![A-Za-z0-9])/g,
  bech32: /(?<![A-Za-z0-9])(?:bc1|BC1|tb1|TB1)[02-9ac-hj-np-zAC-HJ-NP-Z]{8,87}(?![A-Za-z0-9])/g,
  eth: /(?<![A-Za-z0-9])0x[a-fA-F0-9]{40}(?![A-Za-z0-9])/g,
  xmr: /(?<![A-Za-z0-9])[48][1-9A-HJ-NP-Za-km-z]{94}(?:[1-9A-HJ-NP-Za-km-z]{11})?(?![A-Za-z0-9])/g,
  telegram: /(?<![\w])\d{8,10}:AA[A-Za-z0-9_-]{33}(?![\w-])/g,
  discord: /https?:\/\/(?:(?:ptb|canary)\.)?discord(?:app)?\.com\/api\/webhooks\/\d{15,22}\/[A-Za-z0-9_-]{30,100}/gi,
  pemBegin: /-----BEGIN ([A-Z0-9 ]{3,60})-----/g,
  base64: /(?<![A-Za-z0-9+/=])(?:[A-Za-z0-9+/]{4}(?:\r?\n)?){25,}(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?(?![A-Za-z0-9+/])/g
};
const CLOUD_KEYS = [
  { re: /(?<![A-Z0-9])(?:AKIA|ASIA|AGPA|AIDA|AROA|ANPA|ANVA|AIPA|ABIA|ACCA)[A-Z0-9]{16}(?![A-Z0-9])/g, tag: 'AWS access key ID' },
  { re: /(?<![\w])AIza[0-9A-Za-z_-]{35}(?![\w-])/g, tag: 'Google API key' },
  { re: /(?<![\w])gh[pousr]_[A-Za-z0-9]{36}(?![\w])/g, tag: 'GitHub token' },
  { re: /(?<![\w])github_pat_[A-Za-z0-9_]{60,90}(?![\w])/g, tag: 'GitHub fine-grained token' },
  { re: /(?<![\w])xox[abposr]-[A-Za-z0-9-]{10,100}/g, tag: 'Slack token' },
  { re: /https:\/\/hooks\.slack\.com\/services\/T[A-Z0-9]+\/B[A-Z0-9]+\/[A-Za-z0-9]+/g, tag: 'Slack webhook' },
  { re: /(?<![\w])(?:sk|rk)_live_[A-Za-z0-9]{20,99}(?![\w])/g, tag: 'Stripe live secret key' },
  { re: /AccountKey=[A-Za-z0-9+/]{86}==/g, tag: 'Azure storage account key' },
  { re: /(?<![\w])SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}(?![\w-])/g, tag: 'SendGrid API key' },
  { re: /(?<![\w])glpat-[A-Za-z0-9_-]{20}(?![\w-])/g, tag: 'GitLab token' },
  { re: /"private_key_id"\s*:\s*"[a-f0-9]{40}"/g, tag: 'Google service account key' },
  { re: /(?<![\w])ya29\.[0-9A-Za-z_-]{20,}/g, tag: 'Google OAuth access token' }
];
// Suspicious command lines. Each entry is an anchored, bounded prefix `pre` plus
// optional tokens `req` that must follow it (in order) on the same line, or a
// minimum tail length `min`; the indicator is the text from the prefix to the
// end of the line. Evaluated once per line with the first prefix occurrence (a
// later occurrence on the same line has a shorter tail, so it cannot match when
// the first does not): linear in the line length, unlike a single regex with
// "[^\r\n]*X[^\r\n]*" tails, which is quadratic on a line that repeats the keyword.
const COMMANDS = [
  { pre: /\bpowershell(?:\.exe)?\b/gi, req: [/\s-(?:e|en|enc|enco|encod|encodedcommand|ec)\s|\s-(?:nop|noprofile)\b|\s-(?:w|window|windowstyle)\s{1,16}(?:h|hidden)\b|\s-(?:ep|executionpolicy|exec)\s{1,16}(?:bypass|unrestricted)\b|IEX\b|Invoke-Expression|DownloadString|DownloadFile|FromBase64String|Invoke-WebRequest|Start-BitsTransfer|-c(?:ommand)?\s/gi], tag: 'powershell' },
  { pre: /\b(?:IEX|Invoke-Expression)\s{0,16}\(?\s{0,16}\(?\s{0,16}New-Object\s{1,16}(?:System\.)?Net\.WebClient/gi, tag: 'powershell download cradle' },
  { pre: /\bcmd(?:\.exe)?\s{1,16}\/[ck]\s{1,16}/gi, min: 2, tag: 'cmd /c' },
  { pre: /\brundll32(?:\.exe)?\s/gi, min: 3, tag: 'rundll32' },
  { pre: /\bregsvr32(?:\.exe)?\s/gi, req: [/\/(?:s|u|i|n)\b/gi], tag: 'regsvr32' },
  { pre: /\bmshta(?:\.exe)?\s{1,16}["']?(?:https?:|javascript:|vbscript:|about:)/gi, tag: 'mshta' },
  { pre: /\bmshta(?:\.exe)?\s/gi, req: [/\.hta\b/gi], tag: 'mshta' },
  { pre: /\bschtasks(?:\.exe)?\s/gi, req: [/\/(?:create|change|run)\b/gi], tag: 'schtasks' },
  { pre: /\bcertutil(?:\.exe)?\s/gi, req: [/-(?:urlcache|decode|decodehex|encode|split|f)\b/gi], tag: 'certutil' },
  { pre: /\bbitsadmin(?:\.exe)?\s/gi, req: [/\/(?:transfer|addfile|create|SetNotifyCmdLine)\b/gi], tag: 'bitsadmin' },
  { pre: /\bwmic(?:\.exe)?\s/gi, req: [/process\s{1,16}call\s{1,16}create|shadowcopy\s{1,16}delete|\/node:|useraccount|os\s{1,16}get/gi], tag: 'wmic' },
  { pre: /\bvssadmin(?:\.exe)?\s/gi, req: [/delete\s{1,16}shadows|resize\s{1,16}shadowstorage/gi], tag: 'vssadmin shadow copy deletion' },
  { pre: /\bbcdedit(?:\.exe)?\s/gi, req: [/recoveryenabled\s{1,16}no|bootstatuspolicy\s{1,16}ignoreallfailures|\/set|\/deletevalue/gi], tag: 'bcdedit' },
  { pre: /\bwevtutil(?:\.exe)?\s{1,16}(?:cl|clear-log)\s/gi, tag: 'event log clearing' },
  { pre: /\bnet1?(?:\.exe)?\s{1,16}user\s/gi, req: [/\/add/gi], tag: 'net command' },
  { pre: /\bnet1?(?:\.exe)?\s{1,16}localgroup\s{1,16}administrators\s/gi, req: [/\/add/gi], tag: 'net command' },
  { pre: /\bnet1?(?:\.exe)?\s{1,16}(?:stop|share)\s/gi, min: 1, tag: 'net command' },
  { pre: /\breg(?:\.exe)?\s{1,16}(?:add|delete)\s/gi, req: [/\\Run\b|\\RunOnce\b|Image File Execution Options|\\Services\\|DisableAntiSpyware|EnableLUA/gi], tag: 'reg add/delete of sensitive key' },
  { pre: /\bnetsh(?:\.exe)?\s{1,16}(?:advfirewall|firewall|interface\s{1,16}portproxy)/gi, tag: 'netsh firewall / port proxy' },
  { pre: /\b(?:taskkill|tasklist)(?:\.exe)?\s/gi, req: [/\/(?:f|im)\b/gi], tag: 'taskkill' },
  { pre: /\bwscript(?:\.exe)?\s/gi, req: [/\.(?:vbs|js|jse|vbe|wsf)\b/gi], tag: 'wscript' },
  { pre: /\bcscript(?:\.exe)?\s/gi, req: [/\.(?:vbs|js|jse|vbe|wsf)\b/gi], tag: 'cscript' },
  { pre: /\bwbadmin(?:\.exe)?\s{1,16}delete\s/gi, tag: 'backup catalog deletion' },
  { pre: /\b(?:\/bin\/(?:ba)?sh|bash)\s{1,16}-[ci]\s{1,16}/g, min: 3, tag: 'shell -c' },
  { pre: /\b(?:curl|wget)\s/gi, req: [/https?:\/\//gi, /\|\s{0,16}(?:ba)?sh\b/gi], tag: 'download and execute' },
  { pre: /\bchmod\s{1,16}(?:\+x|[0-7]{0,4}7[0-7]{2})\s/g, min: 1, tag: 'chmod executable' },
  { pre: /\b(?:nc|ncat|netcat)\s/gi, req: [/-[a-z]{0,8}e\s{1,16}\/bin\/(?:ba)?sh/gi], tag: 'reverse shell' }
];

function matchCommand(line, c) {
  c.pre.lastIndex = 0;
  const m = c.pre.exec(line);
  if (!m) return -1;
  let pos = m.index + m[0].length;
  if (c.req) {
    for (const r of c.req) {
      r.lastIndex = pos;
      const mm = r.exec(line);
      if (!mm) return -1;
      pos = mm.index + mm[0].length;
    }
  }
  if (c.min && line.length - (m.index + m[0].length) < c.min) return -1;
  return m.index;
}

const GO_METRIC_ROOTS = new Set(['gc', 'sched', 'memory', 'cpu', 'godebug', 'cgo', 'sync']);
const DEV_NAMES = /^(?:null|zero|full|random|urandom|tty\w*|pts|ptmx|shm|mem|kmem|port|console|stdin|stdout|stderr|fd|disk\d*\w*|sd[a-z]\d*|hd[a-z]\d*|nvme\w*|loop\d*|mapper|input|net|tun|tap\d*|kvm|log|cdrom|sr\d+|ram\d*|vd[a-z]\d*|xvd\w*|bpf\d*|dsp|audio|fb\d*|dri|snd|usb|bus|block|char|cpu|mqueue|hugepages|watchdog|rtc\d*|klog|autofs|fuse|vsock)$/;
const PDB_STOP = new Set(['\0', '\r', '\n', '<', '>', '"', '|', '?', '*', '\t']);
const UNIX_ROOTS = new Set(['etc', 'bin', 'sbin', 'usr', 'var', 'tmp', 'dev', 'proc', 'home', 'root', 'opt', 'lib', 'lib64', 'sys', 'run', 'mnt', 'media', 'srv', 'boot', 'Library', 'System', 'Applications', 'Users', 'private', 'Volumes', 'cores', 'data', 'sdcard', 'system', 'storage', 'nix', 'snap']);

// Strings without terminators (Go, Rust) glue a URL to the next string: often a
// hex blob ("..._size)b3312fa7e23e...") or another identifier. Cut the URL where
// a long hex run starts right after a character that cannot introduce one in a
// URL (anything but / = - _ . # ? & : %), and where a second scheme starts.
function cutGluedUrl(u) {
  const second = u.slice(8).search(/(?:https?|ftps?|wss?):\/\//i);
  if (second >= 0) u = u.slice(0, second + 8);
  const re = /[0-9a-f]{24,}/gi;
  let m;
  while ((m = re.exec(u))) {
    const prev = u[m.index - 1];
    if (m.index > 0 && !'/=-_.#?&:%+'.includes(prev) && !/[0-9a-f]/i.test(prev)) return u.slice(0, m.index);
  }
  return u;
}

const TRAIL = new Set(['.', ',', ';', ':', '!', '?', ')', ']', '}', '>', "'", '"', '*']);
function trimTrailing(v) {
  // manual loop: a /[...]+$/ regex is quadratic on a long run of these characters
  let e = v.length;
  while (e > 0 && TRAIL.has(v[e - 1])) e--;
  let u = v.slice(0, e);
  // DER certificates put a SEQUENCE tag byte (0x30 = '0') right after embedded URLs
  if (/\.(?:crl|crt|cer|der|p7c|p7b|htm|html|pdf|cps|asp|aspx|php|txt)0$/i.test(u)) u = u.slice(0, -1);
  else if (/^[a-z]+:\/\/[^/]+0$/i.test(u)) {
    const host = u.replace(/^[a-z]+:\/\//i, '').slice(0, -1);
    const tld = host.split('.').pop().toLowerCase();
    if (TLDS.has(tld)) u = u.slice(0, -1);
  }
  return u;
}

// A Windows path must look like one: prefix, then only path characters, at least one
// segment with a run of 3+ word characters and a letter, and 7+ characters overall. Rejects
// coincidences in binary data such as "D:\U".
const WIN_PATH_CHARS = /^[\w\u00c0-\uffff $~()[\]{}'@#&+=,.!%\\-]*/;
function plausibleWinPath(raw) {
  const pre = /^(?:\\\\\?\\)?(?:[a-zA-Z]:\\|%[A-Za-z_()]{2,30}%\\)/.exec(raw);
  if (!pre) return null;
  const rest = trimEndChars(raw.slice(pre[0].length).match(WIN_PATH_CHARS)[0], (c) => c === 46 || c === 44 || c === 59 || isWhitespaceCode(c));
  const v = pre[0] + rest;
  if (v.length < 7) return null;
  if (!rest.split('\\').some((seg) => seg.length >= 3 && /^[\w\u00c0-\uffff $~()[\]{}'@#&+=,.!%-]+$/.test(seg) && /[A-Za-z0-9_\u00c0-\uffff]{3}/.test(seg) && /[A-Za-z\u00c0-\uffff]/.test(seg))) return null;
  return v;
}

// Shannon entropy (bits per byte) of the 512-byte window centred on `off`.
function windowEntropy(bytes, off) {
  const a = Math.max(0, off - 256), b = Math.min(bytes.length, a + 512);
  const n = b - a;
  if (n < 128) return 0;
  const f = new Uint32Array(256);
  for (let i = a; i < b; i++) f[bytes[i]]++;
  let h = 0;
  for (let i = 0; i < 256; i++) if (f[i]) { const p = f[i] / n; h -= p * Math.log2(p); }
  return h;
}

class Collector {
  constructor() { this.map = new Map(); }
  add(category, value, occ, confidence, tags = [], extra = null) {
    const k = category + '\u0000' + value;
    let e = this.map.get(k);
    if (!e) {
      e = { category, value, confidence, tags: [...tags], occurrences: [] };
      if (extra) Object.assign(e, extra);
      this.map.set(k, e);
    } else {
      for (const t of tags) if (!e.tags.includes(t)) e.tags.push(t);
      const rank = { low: 0, medium: 1, high: 2 };
      if (rank[confidence] > rank[e.confidence]) e.confidence = confidence;
    }
    if (!e.occurrences.some((o) => o.offset === occ.offset && o.encoding === occ.encoding)) e.occurrences.push(occ);
  }
}

function registryTags(v) {
  const t = [];
  const s = v.toLowerCase();
  if (/\\currentversion\\(?:run|runonce|runonceex|runservices|runservicesonce|policies\\explorer\\run)\b/.test(s) || /\\windows nt\\currentversion\\winlogon\b/.test(s) ||
    /\\active setup\\installed components/.test(s) || /\\windows nt\\currentversion\\windows\\(?:load|run|appinit_dlls)/.test(s) || /appinit_dlls/.test(s) ||
    /\\explorer\\(?:user )?shell folders/.test(s) || /\\shellserviceobjectdelayload/.test(s) || /\\currentcontrolset\\control\\session manager\\(?:bootexecute|appcertdlls)/.test(s) ||
    /\\explorer\\browser helper objects/.test(s)) t.push('autorun');
  if (/\\(?:currentcontrolset|controlset\d{3})\\services\b/.test(s)) t.push('services');
  if (/image file execution options/.test(s)) t.push('IFEO');
  if (/\\policies\\microsoft\\windows defender|disableantispyware|disablerealtimemonitoring/.test(s)) t.push('defender tampering');
  if (/\\currentversion\\uninstall\b/.test(s)) t.push('uninstall');
  return t;
}

/** Domain plausibility (TLD allowlist, file-name and code-symbol filters): 'high' | 'medium' | 'low' | null. context 'url' / 'email' relaxes it. */
export function domainOk(d, context) {
  const labels = d.toLowerCase().split('.');
  const tld = labels[labels.length - 1];
  if (!TLDS.has(tld)) return null;
  if (labels.some((l) => l.length > 63 || l.length === 0 || l.startsWith('-') || l.endsWith('-'))) return null;
  if (labels.slice(0, -1).every((l) => /^\d+$/.test(l))) return null;
  const orig = d.split('.');
  const inLink = context === 'url' || context === 'email';
  // PascalCase labels (code namespaces such as System.IO) are not domains outside URLs / e-mail
  if (!inLink && orig.some((l) => /[A-Z]/.test(l) && /[a-z]/.test(l))) return null;
  if (!inLink && labels.length === 2 && EXT_LIKE.has(tld)) return null;
  if (!inLink && CODE_ROOTS.has(labels[0])) return null; // package / symbol names such as runtime.work or reflect.flag.ro
  // reverse-DNS identifiers (bundle ids, Java packages): "com.apple.ls", "org.chromium.x"
  if (!inLink && labels.length >= 3 && ['com', 'org', 'net', 'io', 'edu', 'gov', 'de', 'uk', 'fr', 'me', 'co'].includes(labels[0])) return null;
  if (!inLink && labels.length === 2 && labels[0].length === 1) return null;
  if (!inLink && labels.length === 2 && !STRONG_TLDS.has(tld) && tld.length > 2) return null;
  if (tld === 'com' && labels.length === 2 && FILE_COM.has(labels[0])) return null;
  let confidence = inLink ? 'high' : labels.length >= 3 ? 'medium' : 'medium';
  if (!inLink && EXT_LIKE.has(tld)) confidence = 'low';
  return confidence;
}

const EXE_MAGICS = [
  { b: [0x4d, 0x5a], name: 'PE/DOS executable (MZ)' }, { b: [0x7f, 0x45, 0x4c, 0x46], name: 'ELF executable' },
  { b: [0xcf, 0xfa, 0xed, 0xfe], name: 'Mach-O executable' }, { b: [0xce, 0xfa, 0xed, 0xfe], name: 'Mach-O executable' },
  { b: [0xca, 0xfe, 0xba, 0xbe], name: 'Mach-O universal / Java class' }, { b: [0x50, 0x4b, 0x03, 0x04], name: 'ZIP archive' },
  { b: [0x1f, 0x8b], name: 'gzip data' }, { b: [0x25, 0x50, 0x44, 0x46], name: 'PDF document' },
  { b: [0xd0, 0xcf, 0x11, 0xe0], name: 'OLE compound document' }, { b: [0x37, 0x7a, 0xbc, 0xaf], name: '7-Zip archive' },
  { b: [0x52, 0x61, 0x72, 0x21], name: 'RAR archive' }, { b: [0x89, 0x50, 0x4e, 0x47], name: 'PNG image' }
];
function b64Prefix(s, nBytes = 16) {
  const clean = s.replace(/[\r\n]/g, '').slice(0, Math.ceil(nBytes / 3) * 4);
  try {
    const bin = atob(clean);
    return Uint8Array.from(bin, (c) => c.charCodeAt(0));
  } catch { return null; }
}

/**
 * Extract indicators.
 * @returns {{ indicators: [{category, value, confidence, tags: string[], occurrences: [{offset, encoding}], ...extra}], counts: {[category]: number}, stringCount: number }}
 */
export function extractIocs(bytes, { minLen = 4 } = {}) {
  const strings = extractStringsWithOffsets(bytes, minLen);
  const C = new Collector();
  for (const st of strings) scanString(st, C);
  const indicators = [...C.map.values()];
  // Hits that only occur inside compressed or random-looking data (or inside a packed,
  // high-entropy PE section) are fragments or coincidences, not readable indicators.
  let packedRanges = [];
  if (bytes.length >= 64 && bytes[0] === 0x4d && bytes[1] === 0x5a) {
    try {
      const pe = parsePE(bytes);
      if (!pe.error) packedRanges = pe.sections.filter((x) => x.rawSize >= 1024 && x.entropy >= 7.0 && !/^\.rsrc/i.test(x.name || '')).map((x) => [x.rawPointer, x.rawPointer + x.rawSize, x.name]);
    } catch { packedRanges = []; }
  }
  const inPacked = (off) => packedRanges.find((r) => off >= r[0] && off < r[1]);
  for (const i of indicators) {
    if (i.category === 'base64_blob' || i.category === 'pem') continue;
    if (i.occurrences.every((o) => windowEntropy(bytes, o.offset) >= 7.2)) {
      i.confidence = 'low';
      if (!i.tags.includes('in high-entropy data')) i.tags.push('in high-entropy data');
    } else if (packedRanges.length && i.occurrences.every((o) => inPacked(o.offset))) {
      i.confidence = 'low';
      const sec = inPacked(i.occurrences[0].offset)[2];
      if (!i.tags.includes('inside a compressed / packed section')) i.tags.push('inside a compressed / packed section' + (sec ? ' (' + sec + ')' : ''));
    }
  }
  const order = ['url', 'domain', 'ipv4', 'ipv6', 'email', 'onion', 'user_agent', 'discord_webhook', 'telegram_bot_token', 'cloud_credential', 'pem', 'bitcoin', 'ethereum', 'monero',
    'command', 'registry', 'named_pipe', 'mutex', 'windows_path', 'unc_path', 'unix_path', 'pdb_path', 'base64_blob'];
  indicators.sort((a, b) => order.indexOf(a.category) - order.indexOf(b.category) || a.occurrences[0].offset - b.occurrences[0].offset);
  for (const i of indicators) i.occurrences.sort((a, b) => a.offset - b.offset);
  const counts = {};
  for (const i of indicators) counts[i.category] = (counts[i.category] || 0) + 1;
  return { indicators, counts, stringCount: strings.length };
}

function scanString(st, C) {
  const t = st.text;
  const w = st.encoding === 'utf16le' ? 2 : 1;
  const occ = (idx) => ({ offset: st.offset + idx * w, encoding: st.encoding });
  const urlSpans = [];
  const has = (ch) => t.indexOf(ch) >= 0;

  if (has('://')) {
    for (const m of t.matchAll(RE.url)) {
      const v = trimTrailing(cutGluedUrl(m[0]));
      if (v.length < 10) continue;
      let host = '';
      try { host = new URL(v).hostname; } catch { /* keep host empty */ }
      const tags = [];
      if (/api\.telegram\.org\/bot/i.test(v)) tags.push('Telegram bot API');
      if (/pastebin\.com|paste\.ee|hastebin|ghostbin|transfer\.sh|anonfiles|ngrok|duckdns|no-ip|ddns|raw\.githubusercontent\.com|cdn\.discordapp\.com/i.test(v)) tags.push('commonly abused service');
      if (/^https?:\/\/\d{1,3}(?:\.\d{1,3}){3}/i.test(v)) tags.push('raw IP host');
      let conf = host || /^file:/i.test(v) ? 'high' : 'medium';
      if (host && /^(?:https?|ftps?|wss?):/i.test(v)) {
        const isIp = /^\d{1,3}(?:\.\d{1,3}){3}$/.test(host) || host.startsWith('[');
        const tld = host.split('.').pop().toLowerCase();
        const glued = m.index > 0 && /[A-Za-z0-9]/.test(t[m.index - 1]);
        if (!isIp && host !== 'localhost' && (!host.includes('.') || !TLDS.has(tld))) {
          if (glued) continue; // "...chunkedhttp://upgradechunked": text, not a link
          conf = 'low';
          tags.push(host.includes('.') ? 'host has an unknown top-level domain' : 'single-label host');
        }
      }
      C.add('url', v, occ(m.index), conf, tags);
      urlSpans.push([m.index, m.index + v.length]);
      if (host) {
        if (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(host)) { const c = classifyIPv4(host); if (c) C.add('ipv4', host, occ(m.index), 'high', [c.scope]); }
        else if (/^\[?[0-9a-f:.]+\]?$/i.test(host) && validIPv6(host.replace(/^\[|\]$/g, ''))) C.add('ipv6', host.replace(/^\[|\]$/g, ''), occ(m.index), 'high', []);
        else if (host.endsWith('.onion')) { /* handled below */ }
        else { const conf = domainOk(host, 'url'); if (conf) C.add('domain', host.toLowerCase(), occ(m.index + v.indexOf(host)), conf, ['from URL']); }
      }
    }
  }
  const inUrl = (i) => urlSpans.some(([a, b]) => i >= a && i < b);

  if (has('@')) {
    for (const m of t.matchAll(RE.email)) {
      const v = m[0];
      const dom = v.split('@')[1];
      if (!domainOk(dom, 'email')) continue;
      if (/\.(?:png|jpe?g|gif|svg|webp)$/i.test(v)) continue; // retina image names such as icon@2x.png
      C.add('email', v, occ(m.index), 'high');
      C.add('domain', dom.toLowerCase(), occ(m.index + v.indexOf('@') + 1), 'high', ['from e-mail']);
    }
  }
  if (has('.')) {
    for (const m of t.matchAll(RE.ipv4)) {
      const ip = m[0].split(':')[0];
      const c = classifyIPv4(ip);
      if (!c) continue;
      const pre = t.slice(Math.max(0, m.index - 12), m.index);
      // version-number lookalikes: "v1.2.3.4", "version 6.1.0.0", small dotted numbers
      if (/(?:\bv|ver(?:sion)?\s*[:=]?\s*|build\s*|fileversion\s*|productversion\s*)$/i.test(pre)) continue;
      const allSmall = c.o.every((x) => x < 10);
      let conf = c.scope === 'public' ? 'high' : 'medium';
      const tags = [c.scope];
      if (allSmall) { conf = 'low'; tags.push('possible version number'); }
      if (c.o[3] === 0 && c.o[2] === 0 && c.o[1] === 0 && !inUrl(m.index)) continue; // "4.0.0.0": assembly / file versions, never an address
      if (!inUrl(m.index) && /(?:Version|version|ver)\s*[=:]\s*["']?$|AssemblyVersion|FileVersion|ProductVersion/.test(t.slice(Math.max(0, m.index - 40), m.index))) continue;
      if (c.o[0] <= 2 && c.o[1] <= 39 && !inUrl(m.index)) { conf = 'low'; tags.push('possible ASN.1 object identifier'); }
      if (m[1]) tags.push('port ' + m[1]);
      C.add('ipv4', ip, occ(m.index), inUrl(m.index) ? 'high' : conf, tags);
    }
    for (const m of t.matchAll(RE.domain)) {
      if (inUrl(m.index)) continue;
      const v = m[0];
      if (/\.onion$/i.test(v)) continue;
      // file names such as kernel32.dll are rejected by the TLD allowlist and extension rules
      const prev = t[m.index - 1];
      if (prev === '\\' || prev === '%') continue;
      // package paths and symbols: "net/textproto.nl", "go:itab.net/http.noBody", "*os.File"
      if (prev === '/' || prev === ':' || prev === '*' || t[m.index + v.length] === '/' && /^[a-z0-9]+\.[a-z]+$/.test(v) && !STRONG_TLDS.has(v.split('.').pop())) continue;
      const conf = domainOk(v, null);
      if (!conf) continue;
      C.add('domain', v.toLowerCase(), occ(m.index), conf);
    }
    if (/\.onion/i.test(t)) {
      for (const m of t.matchAll(RE.onion)) {
        const label = m[0].split('.')[0];
        const v3 = label.length === 56;
        if (v3 && !validOnionV3(label)) continue;
        C.add('onion', m[0].toLowerCase(), occ(m.index), v3 ? 'high' : 'medium', [v3 ? 'v3 (checksum valid)' : 'v2 (legacy)']);
      }
    }
  }
  if (has(':')) {
    for (const m of t.matchAll(RE.ipv6)) {
      const v = m[0];
      if (!v.includes('::') && v.split(':').length < 8) continue;
      if (!validIPv6(v)) continue;
      const groups = v.split(':').filter(Boolean);
      if (groups.length < 2 && v !== '::1') continue;
      if (/^\d{1,2}:\d{2}(?::\d{2})?$/.test(v)) continue; // clock times
      if (!/[0-9a-f]{2,}/i.test(v)) continue;
      const lower = v.toLowerCase();
      const tags = [];
      if (lower === '::1') tags.push('loopback');
      else if (/^fe[89ab]/.test(lower)) tags.push('link-local');
      else if (/^f[cd]/.test(lower)) tags.push('unique local');
      else if (/^ff/.test(lower)) tags.push('multicast');
      else if (/^2001:db8:/.test(lower)) tags.push('documentation');
      C.add('ipv6', lower, occ(m.index), groups.length >= 4 ? 'medium' : 'low', tags);
    }
  }
  if (has('\\')) {
    for (const m of t.matchAll(RE.pipe)) C.add('named_pipe', m[0], occ(m.index), 'high');
    for (const m of t.matchAll(RE.registry)) {
      const v = trimEndChars(m[0], (c) => c === 92 || isWhitespaceCode(c));
      if (v.length < 4) continue;
      const tags = registryTags(v);
      C.add('registry', v, occ(m.index), /^HK/i.test(v) || tags.length ? 'high' : 'medium', tags);
    }
    for (const m of t.matchAll(RE.winPath)) {
      const v = plausibleWinPath(m[0]);
      if (!v) continue;
      C.add('windows_path', v, occ(m.index), 'high', /\.pdb$/i.test(v) ? ['PDB'] : []);
    }
    for (const m of t.matchAll(RE.unc)) {
      if (/\\pipe\\/i.test(m[0])) continue;
      C.add('unc_path', trimEndChars(m[0], (c) => c === 46 || c === 44 || c === 59 || isWhitespaceCode(c)), occ(m.index), 'high');
    }
    for (const m of t.matchAll(RE.mutex)) C.add('mutex', m[0].trim(), occ(m.index), 'low', ['kernel object namespace']);
  }
  if (has('/')) {
    for (const m of t.matchAll(RE.unixPath)) {
      if (inUrl(m.index)) continue;
      const v = m[0];
      const seg = v.split('/').filter(Boolean);
      if (seg.length < 2) continue;
      if (/^\/\//.test(v)) continue;
      const root = seg[0];
      const known = UNIX_ROOTS.has(root);
      if (!known && seg.length < 3) continue;
      if (GO_METRIC_ROOTS.has(root) && !known) continue; // Go runtime metric names ("/gc/heap/allocs:bytes")
      if (!known && seg.every((x) => /^[A-Z][A-Za-z0-9]*$/.test(x))) continue; // PDF name sequences ("/Type/Catalog/Pages")
      let pconf = known ? 'high' : 'low';
      const ptags = [];
      if (root === 'dev' && seg[1] && !DEV_NAMES.test(seg[1])) { pconf = 'low'; ptags.push('unknown device name'); }
      if (/[a-z]{2}[A-Z]$/.test(seg[seg.length - 1]) && !/[A-Z]/.test(seg[seg.length - 1].slice(0, -1))) { pconf = 'low'; ptags.push('may be glued to the next byte'); }
      if (/^[\d/.]+$/.test(v)) continue; // dates and fractions
      if (!seg.some((x) => /[A-Za-z]{2}/.test(x))) continue; // runs of single characters are table bytes
      C.add('unix_path', v, occ(m.index), pconf, ptags);
    }
    for (const m of t.matchAll(RE.userAgent)) C.add('user_agent', m[0].trim(), occ(m.index), 'high');
    for (const m of t.matchAll(RE.discord)) C.add('discord_webhook', m[0], occ(m.index), 'high');
  }
  if (/\.pdb/i.test(t)) {
    // Linear: find each ".pdb" and walk back over path characters (at most 400),
    // never past the end of the previous match.
    const re = /\.pdb\b/gi;
    let prevEnd = 0;
    let m;
    while ((m = re.exec(t))) {
      const endIdx = m.index + 4;
      let st = m.index;
      const lim = Math.max(prevEnd, m.index - 400);
      while (st > lim && !PDB_STOP.has(t[st - 1])) st--;
      // an absolute prefix right before the walked span ("C:\", "\\", "/") belongs to the path
      prevEnd = endIdx;
      const raw = t.slice(st, endIdx);
      const v = raw.trim();
      if (v.length < 6) continue;
      C.add('pdb_path', v, occ(st + (raw.length - raw.trimStart().length)), /[\\/]/.test(v) ? 'high' : 'medium');
    }
  }
  if (/[13bB]/.test(t)) {
    for (const m of t.matchAll(RE.btc58)) {
      const p = validBase58Check(m[0]);
      if (!p || p.length !== 21 || (p[0] !== 0 && p[0] !== 5)) continue;
      C.add('bitcoin', m[0], occ(m.index), 'high', [p[0] === 0 ? 'P2PKH (checksum valid)' : 'P2SH (checksum valid)']);
    }
    for (const m of t.matchAll(RE.bech32)) {
      const v = validBech32(m[0]);
      if (!v) continue;
      C.add('bitcoin', m[0], occ(m.index), 'high', [v + ' segwit (checksum valid)', m[0].toLowerCase().startsWith('tb1') ? 'testnet' : 'mainnet']);
    }
  }
  if (has('0x') || has('0X')) {
    for (const m of t.matchAll(RE.eth)) {
      const s = eip55Status(m[0]);
      if (s === 'invalid') continue;
      if (/^0x0{40}$/i.test(m[0]) || /^0x(?:f{40}|([0-9a-f])\1{39})$/i.test(m[0])) continue;
      C.add('ethereum', m[0], occ(m.index), s === 'valid' ? 'high' : 'medium', [s === 'valid' ? 'EIP-55 checksum valid' : 'no checksum (single case)']);
    }
  }
  if (t.length >= 95) {
    for (const m of t.matchAll(RE.xmr)) {
      if (!validMonero(m[0])) continue;
      C.add('monero', m[0], occ(m.index), 'high', [m[0].length === 106 ? 'integrated address (checksum valid)' : (m[0][0] === '8' ? 'subaddress (checksum valid)' : 'standard address (checksum valid)')]);
    }
  }
  if (has(':AA')) for (const m of t.matchAll(RE.telegram)) C.add('telegram_bot_token', m[0], occ(m.index), 'high');
  for (const ck of CLOUD_KEYS) for (const m of t.matchAll(ck.re)) C.add('cloud_credential', m[0], occ(m.index), 'high', [ck.tag]);
  if (has('-----BEGIN')) {
    for (const m of t.matchAll(RE.pemBegin)) {
      const label = m[1];
      const endTag = `-----END ${label}-----`;
      const e = t.indexOf(endTag, m.index);
      const v = e >= 0 ? t.slice(m.index, e + endTag.length) : m[0];
      const tags = [label];
      if (/PRIVATE KEY/.test(label)) tags.push('private key');
      if (e < 0) tags.push('END marker not found in the same string');
      C.add('pem', v, occ(m.index), 'high', tags, { label });
    }
  }
  if (t.length >= 100) {
    for (const m of t.matchAll(RE.base64)) {
      const v = m[0];
      const clean = v.replace(/[\r\n]/g, '');
      if (clean.length < 100) continue;
      if (!/[A-Z]/.test(clean) || !/[a-z]/.test(clean) || !/[0-9]/.test(clean)) continue;
      if (/^[A-Za-z0-9+/]*$/.test(clean) && /ABCDEFGHIJKLMNOP|abcdefghijklmnop/.test(clean)) continue; // alphabets / tables
      const pre = b64Prefix(clean);
      const tags = [];
      let decodesTo = null;
      if (pre) for (const mg of EXE_MAGICS) if (mg.b.every((x, i) => pre[i] === x)) { decodesTo = mg.name; break; }
      if (decodesTo) tags.push('decodes to ' + decodesTo);
      C.add('base64_blob', clean, occ(m.index), decodesTo ? 'high' : 'medium', tags, { length: clean.length, decodesTo });
    }
  }
  // commands: case-insensitive keyword gate
  const lower = t.toLowerCase();
  if (/powershell|iex|invoke-expression|cmd|rundll32|regsvr32|mshta|schtasks|certutil|bitsadmin|wmic|vssadmin|bcdedit|wevtutil|net|reg|taskkill|script|wbadmin|sh |curl|wget|chmod|nc /.test(lower)) {
    const lineRe = /[^\r\n]+/g;
    let lm;
    while ((lm = lineRe.exec(t))) {
      const line = lm[0];
      if (line.length < 4) continue;
      for (const c of COMMANDS) {
        const at = matchCommand(line, c);
        if (at < 0) continue;
        const raw = line.slice(at);
        const v = raw.trim();
        if (v) C.add('command', v, occ(lm.index + at), 'high', [c.tag]);
      }
    }
  }
}

// ===========================================================================
// report
// ===========================================================================
const CAT_TITLES = {
  url: 'URLs', domain: 'Domains', ipv4: 'IPv4 addresses', ipv6: 'IPv6 addresses', email: 'E-mail addresses', onion: 'Onion services',
  user_agent: 'User agents', discord_webhook: 'Discord webhooks', telegram_bot_token: 'Telegram bot tokens', cloud_credential: 'Cloud / API credentials',
  pem: 'PEM blocks', bitcoin: 'Bitcoin addresses', ethereum: 'Ethereum addresses', monero: 'Monero addresses', command: 'Suspicious command lines',
  registry: 'Registry keys', named_pipe: 'Named pipes', mutex: 'Mutex / kernel object names (low confidence)', windows_path: 'Windows paths',
  unc_path: 'UNC paths', unix_path: 'Unix paths', pdb_path: 'PDB paths', base64_blob: 'Long Base64 blobs'
};

export function iocReport(input) {
  let bytes;
  try { bytes = toBytes(input); } catch (e) { return 'Error: could not decode input bytes: ' + e.message; }
  if (!bytes.length) return 'Error: no input bytes supplied.';
  let r;
  try { r = extractIocs(bytes); } catch (e) { return 'Error: indicator extraction failed: ' + e.message; }
  const L = ['Indicators of Compromise', '='.repeat(60)];
  L.push(`Input:       ${bytes.length} bytes, ${r.stringCount} strings (ASCII + UTF-16LE)`);
  L.push(`Indicators:  ${r.indicators.length}`);
  const cats = Object.keys(CAT_TITLES).filter((c) => r.counts[c]);
  if (cats.length) L.push('Summary:     ' + cats.map((c) => `${CAT_TITLES[c]} ${r.counts[c]}`).join(', '));
  for (const c of cats) {
    L.push('');
    L.push(`${CAT_TITLES[c]} (${r.counts[c]})`);
    L.push('-'.repeat(60));
    for (const i of r.indicators.filter((x) => x.category === c)) {
      const val = i.value.replace(/\r?\n/g, '\\n');
      const tags = i.tags.length ? '  [' + i.tags.join(', ') + ']' : '';
      L.push(`  ${val}`);
      L.push(`      confidence ${i.confidence}${tags}`);
      L.push('      at ' + i.occurrences.map((o) => hex(o.offset) + (o.encoding === 'utf16le' ? ' (UTF-16LE)' : '')).join(', '));
    }
  }
  if (!cats.length) { L.push(''); L.push('No indicators found.'); }
  return L.join('\n');
}

export const OPS = [
  { id: 'binary_iocs', name: 'Binary IoC Extraction', category: 'binary_analysis', func: iocReport, params: [] }
];
