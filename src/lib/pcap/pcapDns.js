// DNS / mDNS / LLMNR message parser and NBNS name decoding, plus the
// tunnelling heuristics used by pcap_findings.
import { u16, u32, ip4str, ip6str } from './pcapDecode.js';
import { trimEndSet } from '../util/trimEnd.js';

export const DNS_TYPES = {
  1: 'A', 2: 'NS', 5: 'CNAME', 6: 'SOA', 10: 'NULL', 12: 'PTR', 13: 'HINFO', 15: 'MX', 16: 'TXT', 28: 'AAAA', 32: 'NB', 33: 'SRV',
  35: 'NAPTR', 39: 'DNAME', 41: 'OPT', 43: 'DS', 46: 'RRSIG', 47: 'NSEC', 48: 'DNSKEY', 50: 'NSEC3', 52: 'TLSA', 64: 'SVCB', 65: 'HTTPS',
  99: 'SPF', 252: 'AXFR', 251: 'IXFR', 255: 'ANY', 257: 'CAA',
};
export const RCODES = { 0: 'NOERROR', 1: 'FORMERR', 2: 'SERVFAIL', 3: 'NXDOMAIN', 4: 'NOTIMP', 5: 'REFUSED' };

function readName(b, o, end, nbns) {
  const labels = [];
  let p = o, jumped = false, next = -1, guard = 0;
  for (;;) {
    if (p >= end || guard++ > 128) return { name: labels.join('.'), next: jumped ? next : p, bad: true };
    const l = b[p];
    if (l === 0) { p++; break; }
    if ((l & 0xc0) === 0xc0) {
      if (p + 1 >= end) return { name: labels.join('.'), next: p + 2, bad: true };
      const ptr = ((l & 0x3f) << 8) | b[p + 1];
      if (!jumped) next = p + 2;
      jumped = true;
      if (ptr >= p && guard > 1) return { name: labels.join('.'), next, bad: true };
      p = ptr;
      continue;
    }
    if ((l & 0xc0) !== 0) return { name: labels.join('.'), next: jumped ? next : p + 1, bad: true };
    if (p + 1 + l > end) return { name: labels.join('.'), next: end, bad: true };
    let s = '';
    for (let i = 0; i < l; i++) {
      const c = b[p + 1 + i];
      s += (c >= 0x21 && c < 0x7f && c !== 0x2e && c !== 0x5c) ? String.fromCharCode(c) : (c === 0x2e ? '\\.' : `\\${String(c).padStart(3, '0')}`);
    }
    labels.push(s);
    p += 1 + l;
  }
  let name = labels.join('.');
  if (nbns && labels.length && labels[0].length === 32) name = nbnsDecode(labels[0]) + (labels.length > 1 ? '.' + labels.slice(1).join('.') : '');
  return { name: name || '<Root>', next: jumped ? next : p };
}

export function nbnsDecode(enc) {
  if (!/^[A-P]{32}$/.test(enc)) return enc;
  let s = '';
  for (let i = 0; i < 32; i += 2) s += String.fromCharCode(((enc.charCodeAt(i) - 65) << 4) | (enc.charCodeAt(i + 1) - 65));
  const suffix = s.charCodeAt(15);
  return `${trimEndSet(s.slice(0, 15), ' ')}<${suffix.toString(16).padStart(2, '0')}>`;
}

function rdataText(b, type, o, l, end, nbns) {
  const e = o + l;
  switch (type) {
    case 1: return l === 4 ? ip4str(b, o) : '';
    case 28: return l === 16 ? ip6str(b, o) : '';
    case 2: case 5: case 12: case 39: return readName(b, o, end).name;
    case 15: return `${u16(b, o)} ${readName(b, o + 2, end).name}`;
    case 33: return `${u16(b, o)} ${u16(b, o + 2)} ${u16(b, o + 4)} ${readName(b, o + 6, end).name}`;
    case 16: case 99: {
      const parts = [];
      let p = o;
      while (p < e) { const n = b[p]; let s = ''; for (let i = 0; i < n && p + 1 + i < e; i++) s += String.fromCharCode(b[p + 1 + i]); parts.push(s); p += 1 + n; }
      return parts.map((x) => JSON.stringify(x)).join(' ');
    }
    case 6: {
      const m = readName(b, o, end); const r = readName(b, m.next, end);
      const p = r.next;
      return `${m.name} ${r.name} ${p + 20 <= e ? `${u32(b, p)} ${u32(b, p + 4)} ${u32(b, p + 8)} ${u32(b, p + 12)} ${u32(b, p + 16)}` : ''}`.trim();
    }
    case 32: if (nbns && l >= 6) { const out = []; for (let p = o; p + 6 <= e; p += 6) out.push(ip4str(b, p + 2)); return out.join(' '); } break;
    case 65: case 64: { if (l < 2) return ''; const pr = u16(b, o); const t = readName(b, o + 2, end); return `${pr} ${t.name}`; }
    default: break;
  }
  return `(${l} bytes)`;
}

// Parse a DNS message. Returns null when the bytes are clearly not DNS.
export function parseDns(b, opts = {}) {
  const bad = (reason, extra = {}) => (opts.lenient ? { id: b.length >= 2 ? u16(b, 0) : 0, qr: b.length >= 3 ? b[2] >> 7 : 0, opcode: 0, rcode: b.length >= 4 ? b[3] & 15 : 0, questions: [], answers: [], authority: 0, additional: 0, malformed: true, reason, ...extra } : null);
  if (b.length < 12) return bad(`message shorter than the 12-byte header (${b.length} bytes)`);
  const nbns = !!opts.nbns;
  const id = u16(b, 0), flags = u16(b, 2);
  const qd = u16(b, 4), an = u16(b, 6), ns = u16(b, 8), ar = u16(b, 10);
  if (qd > 64 || an > 512 || ns > 512 || ar > 512) return bad(`implausible section counts (questions ${qd}, answers ${an}, authority ${ns}, additional ${ar})`);
  const m = { id, qr: (flags >> 15) & 1, opcode: (flags >> 11) & 0xf, aa: (flags >> 10) & 1, tc: (flags >> 9) & 1, rd: (flags >> 8) & 1, ra: (flags >> 7) & 1, rcode: flags & 0xf, questions: [], answers: [], authority: 0, additional: 0, malformed: false };
  let p = 12;
  for (let i = 0; i < qd; i++) {
    const n = readName(b, p, b.length, nbns);
    if (n.bad || n.next + 4 > b.length) { m.malformed = true; m.reason = n.bad ? 'unreadable name in question section (bad label or looping compression pointer)' : 'question section truncated'; return m.questions.length || opts.lenient ? m : null; }
    const type = u16(b, n.next), cls = u16(b, n.next + 2);
    m.questions.push({ name: n.name, type, typeName: DNS_TYPES[type] || `TYPE${type}`, cls: cls & 0x7fff, qu: (cls & 0x8000) !== 0 });
    p = n.next + 4;
  }
  const total = an + ns + ar;
  for (let i = 0; i < total; i++) {
    const n = readName(b, p, b.length, nbns);
    if (n.bad || n.next + 10 > b.length) { m.malformed = true; m.reason = n.bad ? 'unreadable name in a resource record (bad label or looping compression pointer)' : 'resource record truncated'; break; }
    const type = u16(b, n.next), cls = u16(b, n.next + 2), ttl = u32(b, n.next + 4), l = u16(b, n.next + 8);
    const rd = n.next + 10;
    if (rd + l > b.length) { m.malformed = true; m.reason = 'resource record data truncated'; break; }
    if (i < an) m.answers.push({ name: n.name, type, typeName: DNS_TYPES[type] || `TYPE${type}`, cls: cls & 0x7fff, ttl, data: rdataText(b, type, rd, l, b.length, nbns) });
    else if (i < an + ns) m.authority++;
    else m.additional++;
    p = rd + l;
  }
  return m;
}

// --- tunnelling heuristics ---------------------------------------------------
// Compact public-suffix data: common multi-label registry suffixes plus tenant zones
// of hosting / storage / CDN / dynamic-DNS providers (each tenant label is its own site).
const MULTI_SUFFIX = new Set(`co.uk org.uk ac.uk gov.uk me.uk ltd.uk plc.uk net.uk sch.uk nhs.uk police.uk com.au net.au org.au edu.au gov.au asn.au id.au
co.nz org.nz net.nz govt.nz ac.nz co.jp ne.jp or.jp ac.jp go.jp ad.jp ed.jp gr.jp lg.jp co.kr or.kr ne.kr go.kr ac.kr re.kr
com.br net.br org.br gov.br edu.br art.br com.cn net.cn org.cn gov.cn edu.cn ac.cn com.hk net.hk org.hk edu.hk gov.hk com.tw net.tw org.tw edu.tw gov.tw idv.tw
com.sg net.sg org.sg edu.sg gov.sg com.my net.my org.my edu.my gov.my co.in net.in org.in gov.in ac.in edu.in firm.in gen.in ind.in co.za org.za web.za gov.za ac.za
com.mx net.mx org.mx gob.mx edu.mx com.ar net.ar org.ar gob.ar com.tr net.tr org.tr gov.tr edu.tr bel.tr com.pl net.pl org.pl edu.pl gov.pl info.pl biz.pl waw.pl
krakow.pl wroc.pl gda.pl poznan.pl lodz.pl com.ua net.ua org.ua gov.ua in.ua kiev.ua co.il org.il net.il ac.il gov.il com.sa net.sa org.sa gov.sa edu.sa com.eg gov.eg edu.eg
co.id or.id ac.id go.id web.id com.ph net.ph org.ph gov.ph com.vn net.vn org.vn gov.vn edu.vn co.th or.th ac.th go.th in.th com.co net.co org.co gov.co edu.co com.pe
gob.pe com.ve co.ve com.ec com.uy com.py com.bo com.do com.gt com.pa com.sv com.ni com.cu com.pk net.pk org.pk gov.pk edu.pk com.bd net.bd org.bd gov.bd com.np com.lk
com.ng org.ng gov.ng edu.ng co.ke or.ke go.ke ac.ke com.gh co.tz co.ug com.et co.zw com.na com.qa net.qa com.kw com.bh com.om co.ae net.ae org.ae gov.ae ac.ae com.lb
com.jo com.ru net.ru org.ru msk.ru spb.ru com.by com.kz org.kz com.ge co.rs org.rs edu.rs com.hr com.cy com.mt com.gr gov.gr com.pt gov.pt com.es nom.es org.es gob.es
gov.it edu.it co.at or.at gv.at ac.at co.hu org.hu gov.hu co.ro com.ro org.ro gov.ro com.bg co.cz gov.cz com.ee gov.lv gov.lt eu.com uk.com us.com gb.com gr.com de.com
jpn.com za.com br.com cn.com sa.com ru.com no.com se.com hu.com co.com gov.uk ac.be gov.be co.no gov.se`.split(/\s+/).filter(Boolean));
const TENANT_ZONES = new Set(`s3.amazonaws.com compute.amazonaws.com elb.amazonaws.com cloudfront.net blob.core.windows.net file.core.windows.net queue.core.windows.net
table.core.windows.net web.core.windows.net dfs.core.windows.net azurewebsites.net scm.azurewebsites.net cloudapp.net cloudapp.azure.com azureedge.net azurefd.net
trafficmanager.net azure-api.net servicebus.windows.net database.windows.net vault.azure.net azurecr.io storage.googleapis.com googleapis.com appspot.com web.app firebaseapp.com
firebaseio.com cloudfunctions.net run.app herokuapp.com herokudns.com github.io githubusercontent.com gitlab.io netlify.app netlify.com vercel.app now.sh pages.dev workers.dev
r2.dev r2.cloudflarestorage.com digitaloceanspaces.com ondigitalocean.app fastly.net global.ssl.fastly.net akamaized.net akamaihd.net edgekey.net edgesuite.net akamaiedge.net
b-cdn.net ngrok.io ngrok-free.app ngrok.app duckdns.org dyndns.org no-ip.org no-ip.com ddns.net hopto.org zapto.org blogspot.com wordpress.com myshopify.com sharepoint.com
wixsite.com glitch.me repl.co replit.dev onrender.com fly.dev elasticbeanstalk.com amplifyapp.com on.aws lambda-url.on.aws backblazeb2.com wasabisys.com
oraclecloud.com myqcloud.com aliyuncs.com cdn77.org kxcdn.com cloudflare.net cdn.cloudflare.net safebrowsing.googleapis.com`.split(/\s+/).filter(Boolean));

export function isReverseZone(name) { return /\.(in-addr|ip6)\.arpa\.?$/i.test(name); }

export function baseDomain(name) {
  const parts = name.toLowerCase().replace(/\.$/, '').split('.');
  if (parts.length <= 2) return parts.join('.');
  // AWS regional service zones: <tenant>.s3[.-]<region>....amazonaws.com etc.
  if (parts[parts.length - 1] === 'com' && parts[parts.length - 2] === 'amazonaws') {
    for (let i = 0; i < parts.length - 2; i++) if (/^(s3|s3-.+|compute|compute-1|elb|execute-api|lambda-url|elasticbeanstalk)$/.test(parts[i])) return i > 0 ? parts.slice(i - 1).join('.') : parts.join('.');
  }
  for (let k = Math.min(5, parts.length - 1); k >= 2; k--) {
    const suf = parts.slice(-k).join('.');
    if (TENANT_ZONES.has(suf) || MULTI_SUFFIX.has(suf)) return parts.slice(-(k + 1)).join('.');
  }
  return parts.slice(-2).join('.');
}
export function shannon(s) {
  if (!s) return 0;
  const f = new Map();
  for (const c of s) f.set(c, (f.get(c) || 0) + 1);
  let h = 0;
  for (const v of f.values()) { const p = v / s.length; h -= p * Math.log2(p); }
  return h;
}

// All of volume, unique subdomains, mean subdomain entropy and mean subdomain length must be met
// for one base domain (reverse zones excluded). Long labels / TXT-NULL share raise the severity.
export const DNS_TUNNEL_THRESHOLDS = {
  minQueries: 30, minUniqueSubdomains: 20, minMeanEntropy: 3.5, minMeanLength: 20, longLabel: 50, txtNullShare: 0.5,
};
