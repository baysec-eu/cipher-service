// HTTP/1.x request/response parsing over reassembled TCP streams, chunked and
// content-encoding decoding (gzip, deflate, br), HTTP/2 cleartext frame summary.
import { Gunzip, Unzlib, Inflate } from 'fflate';
import { brotliDecompress } from './brotli.js';
import { dirData, frameAt } from './pcapTcp.js';

const METHODS = ['GET', 'POST', 'PUT', 'HEAD', 'DELETE', 'OPTIONS', 'PATCH', 'CONNECT', 'TRACE', 'PROPFIND', 'PROPPATCH', 'MKCOL', 'COPY', 'MOVE', 'LOCK', 'UNLOCK', 'REPORT', 'SEARCH', 'SUBSCRIBE', 'NOTIFY', 'M-SEARCH', 'RPC_IN_DATA', 'RPC_OUT_DATA'];
const METHOD_RE = new RegExp(`^(${METHODS.join('|')}) \\S+ HTTP/1\\.[01]\\r?\\n`);

function ascii(b, s, e) {
  let out = '';
  for (let i = s; i < e; i++) out += String.fromCharCode(b[i]);
  return out;
}

export function looksLikeHttpRequest(b) {
  if (!b || b.length < 14) return false;
  return METHOD_RE.test(ascii(b, 0, Math.min(b.length, 2048)).split('\n')[0] + '\n');
}
export function looksLikeHttpResponse(b) {
  return !!b && b.length >= 12 && ascii(b, 0, 8) === 'HTTP/1.' + String.fromCharCode(b[7]) && /^HTTP\/1\.[01] \d{3}/.test(ascii(b, 0, 12));
}
export const H2_PREFACE = 'PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n';

function findHeaderEnd(b, o) {
  const lim = Math.min(b.length, o + 65536);
  for (let i = o; i + 1 < lim; i++) {
    if (b[i] === 10) {
      if (b[i + 1] === 10) return { end: i + 2, hdrEnd: i };
      if (b[i + 1] === 13 && b[i + 2] === 10) return { end: i + 3, hdrEnd: i };
    }
  }
  return null;
}

function parseHead(b, o) {
  const he = findHeaderEnd(b, o);
  if (!he) return null;
  const text = ascii(b, o, he.hdrEnd).replace(/\r$/, "");
  const lines = text.split(/\r?\n/);
  const first = lines.shift();
  const headers = [];
  for (const l of lines) {
    if (/^[ \t]/.test(l) && headers.length) { headers[headers.length - 1][1] += ' ' + l.trim(); continue; }
    const i = l.indexOf(':');
    if (i > 0) headers.push([l.slice(0, i).trim(), l.slice(i + 1).trim()]);
  }
  return { first, headers, bodyStart: he.end };
}

export function hdr(headers, name) {
  const n = name.toLowerCase();
  const h = headers.find(([k]) => k.toLowerCase() === n);
  return h ? h[1] : '';
}

// Returns { body: Uint8Array, end, chunked, error }
function readBody(b, o, headers, isResponse, noBody) {
  if (noBody) return { body: b.subarray(o, o), end: o };
  const te = hdr(headers, 'transfer-encoding').toLowerCase();
  if (te.includes('chunked')) {
    const parts = [];
    let p = o, total = 0, err = '';
    for (let guard = 0; guard < 1e6; guard++) {
      let le = p;
      while (le < b.length && b[le] !== 10) le++;
      if (le >= b.length) { err = 'chunked body truncated (size line missing)'; break; }
      const sizeStr = ascii(b, p, le).replace(/\r$/, '').split(';')[0].trim();
      if (!/^[0-9a-fA-F]+$/.test(sizeStr)) { err = `invalid chunk size line "${sizeStr.slice(0, 40)}"`; break; }
      const size = parseInt(sizeStr, 16);
      p = le + 1;
      if (size === 0) {
        // trailers until empty line
        for (let g = 0; g < 100 && p < b.length; g++) {
          let e2 = p; while (e2 < b.length && b[e2] !== 10) e2++;
          const line = ascii(b, p, e2).replace(/\r$/, '');
          p = Math.min(b.length, e2 + 1);
          if (line === '') break;
        }
        break;
      }
      if (p + size > b.length) { parts.push(b.subarray(p, b.length)); total += b.length - p; err = `chunked body truncated (${size} declared, ${b.length - p} present)`; p = b.length; break; }
      parts.push(b.subarray(p, p + size)); total += size;
      p += size;
      if (b[p] === 13) p++;
      if (b[p] === 10) p++;
    }
    const body = new Uint8Array(total);
    let q = 0; for (const x of parts) { body.set(x, q); q += x.length; }
    return { body, end: p, chunked: true, error: err, truncated: !!err };
  }
  const cl = hdr(headers, 'content-length');
  if (cl !== '' && /^\d+$/.test(cl)) {
    const n = parseInt(cl, 10);
    if (o + n > b.length) return { body: b.subarray(o), end: b.length, error: `body truncated (${n} declared, ${b.length - o} present)`, truncated: true, expected: n };
    return { body: b.subarray(o, o + n), end: o + n };
  }
  if (!isResponse) return { body: b.subarray(o, o), end: o };
  return { body: b.subarray(o), end: b.length, untilClose: true };
}

class LimitError extends Error {}

function streamDecode(Klass, data, limit) {
  const out = [];
  let total = 0;
  const z = new Klass((chunk) => {
    total += chunk.length;
    if (total > limit) throw new LimitError('limit');
    out.push(chunk);
  });
  z.push(data, true);
  const r = new Uint8Array(total);
  let o = 0; for (const c of out) { r.set(c, o); o += c.length; }
  return r;
}

// Decode a Content-Encoding chain. Returns { data, steps, error, limitHit }
export function decodeContent(body, encodingHeader, limit) {
  const encs = encodingHeader.toLowerCase().split(',').map((s) => s.trim()).filter((s) => s && s !== 'identity');
  let data = body;
  const steps = [];
  for (let i = encs.length - 1; i >= 0; i--) {
    const e = encs[i];
    try {
      if (e === 'gzip' || e === 'x-gzip') data = streamDecode(Gunzip, data, limit);
      else if (e === 'deflate') {
        try { data = streamDecode(Unzlib, data, limit); } catch (err) { if (err instanceof LimitError) throw err; data = streamDecode(Inflate, data, limit); }
      } else if (e === 'br') data = brotliDecompress(data, { maxOutput: limit });
      else return { data, steps, error: `unsupported content-encoding "${e}"` };
      steps.push(e);
    } catch (err) {
      if (err instanceof LimitError || /exceed/i.test(err.message || '')) return { data: body, steps, error: `decoded size exceeds the limit of ${limit} bytes (raise the decoded-size limit parameter)`, limitHit: true };
      return { data: body, steps, error: `${e} decoding failed: ${err.message}` };
    }
  }
  return { data, steps };
}

function fileNameFor(uri, headers, idx) {
  const cd = hdr(headers, 'content-disposition');
  let m = cd.match(/filename\*=(?:UTF-8'')?([^;]+)/i) || cd.match(/filename="([^"]+)"/i) || cd.match(/filename=([^;]+)/i);
  if (m) { try { return decodeURIComponent(m[1].trim()); } catch { return m[1].trim(); } }
  if (uri) {
    const path = uri.replace(/^[a-z]+:\/\/[^/]+/i, '').split(/[?#]/)[0];
    const base = path.split('/').pop();
    if (base) { try { return decodeURIComponent(base); } catch { return base; } }
  }
  return `object${idx}`;
}

// Parse one TCP stream as HTTP/1.x.  Returns { transactions, warnings, upgraded }
export function parseHttpStream(st, opts) {
  const limit = opts.maxDecoded;
  const cb = dirData(st, 0), sb = dirData(st, 1);
  const warnings = [];
  const requests = [];
  let o = 0;
  while (o < cb.length) {
    const h = parseHead(cb, o);
    if (!h || !/^[A-Z-_]+ \S+ HTTP\/\d\.\d$/.test(h.first)) { if (o < cb.length && requests.length) warnings.push(`stream ${st.index}: ${cb.length - o} client byte(s) after request ${requests.length} are not HTTP`); break; }
    const [method, uri, version] = h.first.split(' ');
    const rb = readBody(cb, h.bodyStart, h.headers, false, false);
    const req = { method, uri, version, headers: h.headers, startFrame: frameAt(st, 0, o), frame: frameAt(st, 0, Math.max(o, rb.end - 1)), host: hdr(h.headers, 'host'), userAgent: hdr(h.headers, 'user-agent'), rawBody: rb.body, truncated: !!rb.truncated, expectedSize: rb.expected || 0 };
    if (rb.error) warnings.push(`stream ${st.index} request ${requests.length + 1}: ${rb.error}`);
    requests.push(req);
    if (rb.end <= o) break;
    o = rb.end;
    if (method === 'CONNECT') break;
  }
  const responses = [];
  o = 0;
  let ri = 0, upgraded = false;
  while (o < sb.length) {
    const h = parseHead(sb, o);
    if (!h || !/^HTTP\/\d\.\d \d{3}/.test(h.first)) { if (responses.length) warnings.push(`stream ${st.index}: ${sb.length - o} server byte(s) after response ${responses.length} are not HTTP`); break; }
    const m = h.first.match(/^HTTP\/(\d\.\d) (\d{3}) ?(.*)$/);
    const status = parseInt(m[2], 10);
    const req = requests[ri];
    const informational = status >= 100 && status < 200 && status !== 101;
    const noBody = informational || status === 204 || status === 304 || status === 101 || (req && req.method === 'HEAD') || (req && req.method === 'CONNECT' && status < 300);
    const rb = readBody(sb, h.bodyStart, h.headers, true, noBody);
    const res = { version: m[1], status, reason: m[3], headers: h.headers, startFrame: frameAt(st, 1, o), frame: frameAt(st, 1, Math.max(o, rb.end - 1)), rawBody: rb.body, chunked: !!rb.chunked, truncated: !!rb.truncated, expectedSize: rb.expected || 0, untilClose: !!rb.untilClose };
    if (rb.error) warnings.push(`stream ${st.index} response ${responses.length + 1}: ${rb.error}`);
    responses.push({ res, reqIndex: informational ? -1 : ri });
    if (!informational) ri++;
    if (rb.end <= o) break;
    o = rb.end;
    if (status === 101 || (req && req.method === 'CONNECT' && status < 300)) { upgraded = true; break; }
  }
  const tx = requests.map((req) => ({ req, res: null }));
  for (const { res, reqIndex } of responses) {
    if (reqIndex < 0) continue;
    if (reqIndex < tx.length) tx[reqIndex].res = res;
    else tx.push({ req: null, res });
  }
  for (const t of tx) {
    for (const part of [t.req, t.res]) {
      if (!part) continue;
      const ce = hdr(part.headers, 'content-encoding');
      if (ce && part.rawBody.length) {
        const r = decodeContent(part.rawBody, ce, limit);
        part.body = r.data; part.encoding = ce;
        if (r.error) part.decodeError = r.error;
        if (r.limitHit) part.limitHit = true;
      } else part.body = part.rawBody;
    }
  }
  return { transactions: tx, warnings, upgraded };
}

export function httpObjectName(t, idx) {
  return fileNameFor(t.req ? t.req.uri : '', t.res ? t.res.headers : [], idx);
}
export function httpUploadName(t, idx) {
  return fileNameFor(t.req ? t.req.uri : '', t.req ? t.req.headers : [], idx);
}

// HTTP/2 cleartext summary for one stream
const H2_TYPES = ['DATA', 'HEADERS', 'PRIORITY', 'RST_STREAM', 'SETTINGS', 'PUSH_PROMISE', 'PING', 'GOAWAY', 'WINDOW_UPDATE', 'CONTINUATION'];
export function parseH2Stream(st) {
  const out = { frames: {}, streams: new Set(), dataBytes: 0, warnings: [], data: new Map() };
  for (let dir = 0; dir < 2; dir++) {
    const b = dirData(st, dir);
    let o = 0;
    if (dir === 0) {
      if (ascii(b, 0, 24) === H2_PREFACE) o = 24;
      else {
        // h2c upgrade: skip the HTTP/1.1 request
        const h = parseHead(b, 0);
        if (h && /upgrade/i.test(hdr(h.headers, 'connection'))) o = h.bodyStart;
        if (ascii(b, o, o + 24) === H2_PREFACE) o += 24;
      }
    } else if (looksLikeHttpResponse(b)) {
      const h = parseHead(b, 0);
      if (h) o = h.bodyStart;
    }
    while (o + 9 <= b.length) {
      const len = (b[o] << 16) | (b[o + 1] << 8) | b[o + 2];
      const type = b[o + 3];
      const sid = ((b[o + 5] & 0x7f) << 24 | (b[o + 6] << 16) | (b[o + 7] << 8) | b[o + 8]) >>> 0;
      const name = `${dir === 0 ? 'client' : 'server'} ${H2_TYPES[type] || `type ${type}`}`;
      out.frames[name] = (out.frames[name] || 0) + 1;
      if (sid) out.streams.add(sid);
      if (o + 9 + len > b.length) { out.warnings.push(`HTTP/2 frame at offset ${o} truncated`); break; }
      if (type === 0) {
        out.dataBytes += len;
        let ds = o + 9, de = o + 9 + len;
        if (b[o + 4] & 0x08) { const pad = b[ds]; ds += 1; de -= pad; }
        const k = `${dir}|${sid}`;
        let e = out.data.get(k);
        if (!e) { e = { dir, sid, parts: [], frame: frameAt(st, dir, o) }; out.data.set(k, e); }
        if (de > ds) e.parts.push(b.subarray(ds, de));
      }
      o += 9 + len;
    }
  }
  out.streams = out.streams.size;
  out.objects = [...out.data.values()].map((e) => { const n = e.parts.reduce((a, p) => a + p.length, 0); const d = new Uint8Array(n); let q = 0; for (const p of e.parts) { d.set(p, q); q += p.length; } return { dir: e.dir, sid: e.sid, frame: e.frame, data: d }; }).filter((x) => x.data.length);
  delete out.data;
  return out;
}
