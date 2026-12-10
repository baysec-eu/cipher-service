/**
 * Generic ASN.1 (DER / BER) tree viewer and SNMP message viewer.
 *
 * asn1Nodes(bytes, start, end, opts) -> { nodes, warnings, listing, count }
 *   Every element as a viewer Node with type-aware value decoding, OID names,
 *   encapsulated DER inside OCTET STRING / BIT STRING, BER indefinite lengths,
 *   byte ranges, and a precise error (plus the partial tree) on truncation.
 *   opts.maxNodes (default 2,000,000) is a visible safety limit.
 *   opts.encapsulation (default true)
 * asn1Element(bytes, tlv, depth, ctx) -> Node for one parsed derReader TLV (used by pki.js)
 * diagnoseTLV(bytes, offset, end) -> precise description of why no element fits
 */

import { readTLV, decodeOID, decodeString, decodeTime, tagName, hexOf } from '../binary/derReader.js';
import { node, rng, result, sum, finding, viewerOp, safeParse } from './tree.js';
import { oidLabel } from './oids.js';

const STRING_TAGS = new Set([12, 18, 19, 20, 21, 22, 25, 26, 27, 28, 30]);

export function bigIntOf(c) {
  if (!c.length) return 0n;
  let v = 0n;
  for (let i = 0; i < c.length; i++) v = (v << 8n) | BigInt(c[i]);
  if (c[0] & 0x80) v -= 1n << BigInt(c.length * 8);
  return v;
}

function printable(c) {
  if (!c.length) return false;
  let p = 0;
  for (let i = 0; i < c.length; i++) { const b = c[i]; if ((b >= 0x20 && b < 0x7f) || b === 9 || b === 10 || b === 13) p++; }
  return p === c.length;
}

function latin(c) { let s = ''; for (let i = 0; i < c.length; i++) s += String.fromCharCode(c[i]); return s; }

/** Explain why no TLV can be read at `p` (truncation, bad length, missing EOC). */
export function diagnoseTLV(bytes, p, end) {
  if (p >= end) return { msg: 'no data at offset ' + p };
  const tagStart = p;
  const tag = bytes[p++];
  let num = tag & 0x1f;
  const constructed = (tag & 0x20) !== 0;
  if (num === 0x1f) {
    num = 0;
    let n = 0;
    for (;;) {
      if (p >= end) return { msg: 'identifier octets at offset ' + tagStart + ' run past the end of the data (offset ' + end + ')' };
      const b = bytes[p++];
      num = num * 128 + (b & 0x7f);
      if (++n > 4) return { msg: 'tag number at offset ' + tagStart + ' uses more than 4 continuation octets' };
      if (!(b & 0x80)) break;
    }
  }
  const tn = tagName({ cls: tag >> 6, num, constructed });
  if (p >= end) return { msg: tn + ' at offset ' + tagStart + ': length octet missing (data ends at offset ' + end + ')', tag, constructed, num, cs: p };
  const lb = bytes[p++];
  if (lb === 0x80) {
    if (!constructed) return { msg: 'primitive ' + tn + ' at offset ' + tagStart + ' uses an indefinite length (only constructed elements may)', tag, constructed, num, cs: p };
    return { msg: tn + ' at offset ' + tagStart + ' has an indefinite length but no end-of-contents octets before offset ' + end, tag, constructed, num, cs: p, len: end - p, partial: true };
  }
  let len = lb;
  if (lb > 0x80) {
    const n = lb & 0x7f;
    if (n > 6) return { msg: tn + ' at offset ' + tagStart + ' declares a ' + n + '-octet length field (unsupported, data is probably not ASN.1)', tag, constructed, num, cs: p };
    if (p + n > end) return { msg: tn + ' at offset ' + tagStart + ': ' + n + ' length octets run past the end of the data (offset ' + end + ')', tag, constructed, num, cs: p };
    len = 0;
    for (let i = 0; i < n; i++) len = len * 256 + bytes[p++];
  } else if (lb === 0xff) return { msg: 'reserved length octet 0xFF at offset ' + (p - 1), tag, constructed, num, cs: p };
  if (p + len > end) return { msg: tn + ' at offset ' + tagStart + ' declares ' + len + ' content bytes but only ' + (end - p) + ' remain (data ends at offset ' + end + ')', tag, constructed, num, cs: p, len: end - p, partial: true, declared: len };
  return { msg: 'malformed element at offset ' + tagStart + ' (nested content does not parse)', tag, constructed, num, cs: p, len, partial: true };
}

function tryEncapsulated(bytes, cs, ce) {
  if (ce - cs < 2) return false;
  let p = cs;
  let count = 0;
  let first = null;
  while (p < ce) {
    const t = readTLV(bytes, p, ce);
    if (!t || t.end <= p) return false;
    if (!first) first = t;
    p = t.end;
    if (++count > 64) return false;
  }
  if (p !== ce) return false;
  if (first.constructed) return true;
  // a lone primitive: accept only common universal types (avoid random-byte false positives)
  return count === 1 && first.cls === 0 && [1, 2, 4, 5, 6, 12, 19, 22, 23, 24].includes(first.num) && first.end === ce && (first.num !== 2 || ce - cs <= 32);
}

export function decodePrimitive(bytes, h) {
  const c = bytes.subarray(h.cs, h.ce);
  const out = { value: undefined, note: undefined };
  if (h.cls !== 0) {
    out.value = hexOf(c);
    if (printable(c)) out.note = 'text "' + latin(c) + '"';
    return out;
  }
  switch (h.num) {
    case 1: out.value = c.length === 1 ? (c[0] ? 'TRUE' : 'FALSE') : hexOf(c); if (c.length === 1 && c[0] && c[0] !== 0xff) out.note = 'non-DER TRUE value 0x' + c[0].toString(16); break;
    case 2: case 10: {
      const v = bigIntOf(c);
      out.value = v.toString();
      if (c.length > 4) out.note = 'hex ' + hexOf(c) + ', ' + c.length + ' bytes';
      if (c.length > 1 && ((c[0] === 0 && !(c[1] & 0x80)) || (c[0] === 0xff && (c[1] & 0x80)))) out.note = (out.note ? out.note + '; ' : '') + 'non-minimal encoding';
      break;
    }
    case 3: { const unused = c[0] || 0; out.value = hexOf(c.subarray(1)); out.note = (c.length - 1) * 8 - unused + ' bits' + (unused ? ', ' + unused + ' unused' : ''); break; }
    case 4: out.value = hexOf(c); if (c.length && printable(c)) out.note = 'text "' + latin(c) + '"'; break;
    case 5: out.value = 'NULL'; if (c.length) out.note = 'non-empty NULL'; break;
    case 6: { const oid = decodeOID(c); out.value = oid; const n = oidLabel(oid); if (n !== oid) out.note = n; break; }
    case 13: { // RELATIVE-OID
      const parts = []; let v = 0;
      for (const b of c) { v = v * 128 + (b & 0x7f); if (!(b & 0x80)) { parts.push(v); v = 0; } }
      out.value = parts.join('.'); break;
    }
    case 23: case 24: { const t = decodeTime(h, bytes); out.value = t.raw; out.note = t.date ? t.iso : 'unparseable time'; break; }
    case 9: out.value = hexOf(c); out.note = 'REAL'; break;
    default:
      if (STRING_TAGS.has(h.num)) out.value = decodeString(h, bytes);
      else out.value = hexOf(c);
  }
  return out;
}

// Empty -> 2,000,000; an explicit limit below 1 (e.g. 0) is an error.
function nodeLimit(v) {
  if (v === undefined || v === null || v === '' || Number.isNaN(Number(v))) return 2000000;
  const n = Math.floor(Number(v));
  if (n < 1) throw new Error('Node limit must be at least 1 (got ' + n + ')');
  return n;
}

/**
 * Build Nodes for TLVs in [start, end). ctx = { warnings, count, maxNodes, encapsulation, listing, depth0 }
 */
function walk(bytes, start, end, depth, ctx, encap) {
  const nodes = [];
  let p = start;
  while (p < end) {
    if (ctx.count >= ctx.maxNodes) {
      if (!ctx.limitHit) { ctx.limitHit = true; ctx.warnings.push('Node limit ' + ctx.maxNodes + ' reached at offset ' + p + '; the rest is not expanded (raise the limit to see it).'); }
      break;
    }
    // padding of zeros after a definite-length structure at top level is common in captures
    const h = readTLV(bytes, p, end);
    if (!h || h.end <= p) {
      const d = diagnoseTLV(bytes, p, end);
      ctx.warnings.push(d.msg + '.');
      ctx.count++;
      const n = node(d.tag !== undefined ? tagName({ cls: d.tag >> 6, num: d.num, constructed: d.constructed }) : 'invalid', 'error', undefined, { raw: rng(p, end - p), flag: 'high', note: d.msg });
      if (d.partial && d.constructed && d.cs < end) {
        n.children = walk(bytes, d.cs, end, depth + 1, ctx, encap);
      } else if (d.cs !== undefined && d.cs <= end) n.value = hexOf(bytes.subarray(d.cs, end));
      if (ctx.listing) ctx.listing.push(String(p).padStart(5) + ':d=' + String(depth).padEnd(2) + ' ERROR: ' + d.msg);
      nodes.push(n);
      break;
    }
    nodes.push(asn1Element(bytes, h, depth, ctx, encap));
    p = h.end;
  }
  return nodes;
}

export function asn1Element(bytes, h, depth, ctx, encap = false) {
  ctx.count = (ctx.count || 0) + 1;
  const tn = tagName(h);
  const n = node(tn, h.constructed ? 'constructed' : 'primitive', undefined, { raw: rng(h.start, h.end - h.start) });
  const notes = [];
  if (h.indefinite) notes.push('indefinite length (BER)');
  if (ctx.listing) ctx.listing.push((encap ? '>' : ' ') + String(h.start).padStart(5) + ':d=' + String(depth).padEnd(2) + ' hl=' + h.headerLen + ' l=' + String(h.len).padStart(4) + ' ' + (h.constructed ? 'cons' : 'prim') + ': ' + tn);
  if (h.constructed) {
    n.children = walk(bytes, h.cs, h.ce, depth + 1, ctx, encap);
    notes.push(n.children.length + ' element' + (n.children.length === 1 ? '' : 's'));
  } else {
    const d = decodePrimitive(bytes, h);
    n.value = d.value;
    if (d.note) notes.push(d.note);
    if (ctx.listing) ctx.listing[ctx.listing.length - 1] += d.value !== undefined && d.value.length <= 80 ? ' :' + d.value : '';
    if (ctx.encapsulation !== false && h.cls === 0 && (h.num === 4 || (h.num === 3 && bytes[h.cs] === 0))) {
      const cs = h.num === 3 ? h.cs + 1 : h.cs;
      if (tryEncapsulated(bytes, cs, h.ce)) {
        n.children = walk(bytes, cs, h.ce, depth + 1, ctx, true);
        notes.push('encapsulates DER');
      }
    }
  }
  if (notes.length) n.note = notes.join('; ');
  return n;
}

export function asn1Nodes(bytes, start = 0, end = bytes.length, opts = {}) {
  const ctx = { warnings: [], count: 0, maxNodes: nodeLimit(opts.maxNodes), encapsulation: opts.encapsulation !== false, listing: opts.listing === false ? null : [] };
  const nodes = walk(bytes, start, end, 0, ctx, false);
  return { nodes, warnings: ctx.warnings, listing: ctx.listing, count: ctx.count, limitHit: !!ctx.limitHit };
}

/** True when the whole input is one (or a run of) well-formed TLV(s). */
export function looksLikeDer(bytes) {
  if (!bytes || bytes.length < 2) return 0;
  const t = readTLV(bytes, 0, bytes.length);
  if (!t) return 0;
  if (t.end === bytes.length) return t.constructed ? 1 : 0.5;
  return 0.3;
}

const KNOWN_UNIVERSAL = new Set([1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30]);

function primitiveOk(bytes, h) {
  const c = bytes.subarray(h.cs, h.ce);
  switch (h.num) {
    case 1: return c.length === 1;
    case 2: case 10: return c.length >= 1 && !(c.length > 1 && ((c[0] === 0 && !(c[1] & 0x80)) || (c[0] === 0xff && (c[1] & 0x80))));
    case 3: return c.length >= 1 && c[0] <= 7 && !(c.length === 1 && c[0] !== 0);
    case 5: return c.length === 0;
    case 6: case 13:
      if (!c.length || (c[c.length - 1] & 0x80)) return false;
      for (let i = 0; i < c.length; i++) if (c[i] === 0x80 && (i === 0 || !(c[i - 1] & 0x80))) return false;
      return true;
    case 18: return /^[0-9 ]*$/.test(latin1(c));
    case 19: return /^[A-Za-z0-9 '()+,\-./:=?]*$/.test(latin1(c));
    case 22: case 26: return c.every((b) => b < 0x80);
    case 23: return /^\d{10,12}(Z|[+-]\d{4})$/.test(latin1(c));
    case 24: return /^\d{10,14}([.,]\d+)?(Z|[+-]\d{4})?$/.test(latin1(c));
    case 30: return c.length % 2 === 0;
    case 28: return c.length % 4 === 0;
    case 12: { try { new TextDecoder('utf-8', { fatal: true }).decode(c); return true; } catch { return false; } }
    default: return true;
  }
}

function latin1(c) { let s = ''; for (let i = 0; i < c.length && i < 4096; i++) s += String.fromCharCode(c[i]); return s; }

/**
 * Structural plausibility of DER/BER input, 0..1.
 * { score, trailing, nodes, depth, reason }: the whole input must be covered by at most a
 * few TLVs, every constructed element must be exactly filled by its children, universal
 * tags must be known and correctly primitive/constructed, primitive contents must be valid
 * for their type (BOOLEAN length, OID encoding, time syntax, string alphabets ...).
 */
export function derPlausibility(bytes, maxNodes = 200000) {
  const out = { score: 0, trailing: 0, nodes: 0, depth: 0, top: 0, reason: '' };
  if (!bytes || bytes.length < 2) { out.reason = 'too short'; return out; }
  let bad = null;
  function walk(start, end, depth) {
    let p = start;
    while (p < end) {
      if (++out.nodes > maxNodes) return;
      const h = readTLV(bytes, p, end);
      if (!h || h.end <= p) { bad = 'malformed element at offset ' + p; return; }
      if (depth > out.depth) out.depth = depth;
      if (h.cls === 0) {
        if (!KNOWN_UNIVERSAL.has(h.num)) { bad = 'unknown universal tag ' + h.num + ' at offset ' + p; return; }
        if ((h.num === 16 || h.num === 17) && !h.constructed) { bad = 'primitive SEQUENCE/SET at offset ' + p; return; }
        if (!h.constructed && !primitiveOk(bytes, h)) { bad = 'invalid ' + tagName(h) + ' content at offset ' + p; return; }
        if (h.constructed && [1, 2, 5, 6, 9, 10, 13].includes(h.num)) { bad = 'constructed ' + tagName(h) + ' at offset ' + p; return; }
      }
      if (h.constructed) { walk(h.cs, h.ce, depth + 1); if (bad) return; }
      p = h.end;
    }
  }
  // top level: count elements until something does not parse
  let p = 0;
  while (p < bytes.length) {
    const h = readTLV(bytes, p, bytes.length);
    if (!h || h.end <= p) break;
    out.top++;
    if (h.constructed) walk(h.cs, h.ce, 1);
    else if (h.cls === 0 && (!KNOWN_UNIVERSAL.has(h.num) || !primitiveOk(bytes, h))) bad = 'invalid top-level ' + tagName(h);
    if (bad) break;
    p = h.end;
    if (out.top > 4) break;
  }
  out.trailing = bytes.length - p;
  if (bad) { out.reason = bad; return out; }
  if (!out.top) { out.reason = 'no element'; return out; }
  if (out.trailing > 0) { out.reason = out.trailing + ' trailing bytes'; out.score = 0.2; return out; }
  if (out.top > 4) { out.reason = 'too many top-level elements'; out.score = 0.2; return out; }
  const first = readTLV(bytes, 0, bytes.length);
  if (!first.constructed) {
    // a lone primitive: plausible only for a known type with some content
    out.score = first.cls === 0 && first.len >= 2 ? 0.5 : 0.2;
    out.reason = 'single primitive element';
    return out;
  }
  out.score = out.nodes >= 3 && out.depth >= 1 ? 1 : 0.6;
  if (out.top > 1) out.score -= 0.2;
  return out;
}

// ---------------------------------------------------------------------------
// generic viewer
// ---------------------------------------------------------------------------
const asn1Viewer = {
  id: 'asn1',
  label: 'ASN.1 (DER / BER)',
  group: 'PKI and keys',
  detect(bytes, text) {
    if (text != null && bytes.length && bytes[0] !== 0x30) return 0;
    if (!bytes || bytes.length < 2) return 0;
    const t = readTLV(bytes, 0, bytes.length);
    if (!t) return 0;
    const pl = derPlausibility(bytes, 20000);
    if (pl.score < 0.5 && !(pl.nodes > 20000)) return 0;
    return pl.score >= 1 ? 0.5 : 0.3;
  },
  parse: safeParse('ASN.1', (bytes, text, opts) => {
    const res = result('ASN.1 (DER / BER)');
    const maxNodes = nodeLimit(opts.maxNodes);
    const a = asn1Nodes(bytes, 0, bytes.length, { maxNodes });
    res.tree.children = a.nodes;
    res.warnings.push(...a.warnings);
    res.ok = a.nodes.length > 0 && a.nodes[0].type !== 'error';
    const pl = derPlausibility(bytes, maxNodes);
    res.plausibility = pl.nodes > maxNodes ? 1 : pl.score;
    res.trailing = pl.trailing;
    if (pl.score < 0.5) res.warnings.push('Implausible ASN.1 structure: ' + pl.reason + '.');
    let ber = false, maxDepth = 0;
    (function scan(ns, d) { for (const n of ns) { if (n.note && /indefinite/.test(n.note)) ber = true; if (d > maxDepth) maxDepth = d; if (n.children) scan(n.children, d + 1); } })(a.nodes, 0);
    res.format = ber ? 'ASN.1 BER (indefinite lengths)' : 'ASN.1 DER';
    sum(res, 'Top-level elements', a.nodes.length);
    sum(res, 'Elements', a.count);
    sum(res, 'Max depth', maxDepth);
    sum(res, 'Size', bytes.length + ' bytes');
    if (a.nodes.length > 1) res.warnings.push(a.nodes.length + ' top-level elements (trailing data after the first element).');
    if (a.limitHit) finding(res, 'info', 'Node limit reached', 'Increase the node limit parameter to expand everything.');
    res.text = a.listing.join('\n');
    return res;
  }),
};

// ---------------------------------------------------------------------------
// SNMP (v1 / v2c / v3)
// ---------------------------------------------------------------------------
const PDU_TYPES = { 0: 'GetRequest', 1: 'GetNextRequest', 2: 'Response', 3: 'SetRequest', 4: 'Trap (v1)', 5: 'GetBulkRequest', 6: 'InformRequest', 7: 'SNMPv2-Trap', 8: 'Report' };
const ERR_STATUS = ['noError', 'tooBig', 'noSuchName', 'badValue', 'readOnly', 'genErr', 'noAccess', 'wrongType', 'wrongLength', 'wrongEncoding', 'wrongValue', 'noCreation', 'inconsistentValue', 'resourceUnavailable', 'commitFailed', 'undoFailed', 'authorizationError', 'notWritable', 'inconsistentName'];
const GENERIC_TRAP = ['coldStart', 'warmStart', 'linkDown', 'linkUp', 'authenticationFailure', 'egpNeighborLoss', 'enterpriseSpecific'];

function kids(bytes, h) {
  const out = [];
  let p = h.cs;
  while (p < h.ce) { const t = readTLV(bytes, p, h.ce); if (!t || t.end <= p) break; out.push(t); p = t.end; }
  return out;
}
function intOf(bytes, h) { return h ? bigIntOf(bytes.subarray(h.cs, h.ce)) : null; }

function snmpValue(bytes, h, ctx) {
  const c = bytes.subarray(h.cs, h.ce);
  const r = rng(h.start, h.end - h.start);
  if (h.cls === 1) {
    const names = { 0: 'IpAddress', 1: 'Counter32', 2: 'Gauge32', 3: 'TimeTicks', 4: 'Opaque', 5: 'NsapAddress', 6: 'Counter64', 7: 'UInteger32' };
    const t = names[h.num] || 'application ' + h.num;
    if (h.num === 0) return node('value', t, Array.from(c).join('.'), { raw: r });
    if (h.num === 4) return node('value', t, hexOf(c), { raw: r });
    let v = 0n; for (const b of c) v = (v << 8n) | BigInt(b);
    const nd = node('value', t, v.toString(), { raw: r });
    if (h.num === 3) { const s = Number(v) / 100; nd.note = Math.floor(s / 86400) + 'd ' + new Date((s % 86400) * 1000).toISOString().slice(11, 19); }
    return nd;
  }
  if (h.cls === 2 && !h.constructed) return node('value', ['noSuchObject', 'noSuchInstance', 'endOfMibView'][h.num] || 'context ' + h.num, '', { raw: r });
  if (h.cls === 0 && h.num === 4 && c.length && printable(c)) return node('value', 'OCTET STRING', latin(c), { raw: r, note: 'hex ' + hexOf(c) });
  const e = asn1Element(bytes, h, 0, ctx);
  e.key = 'value';
  return e;
}

function snmpPdu(bytes, h, res, ctx, path) {
  const type = PDU_TYPES[h.num] || 'PDU ' + h.num;
  const ks = kids(bytes, h);
  const pdu = node('pdu', type, undefined, { raw: rng(h.start, h.end - h.start), children: [] });
  sum(res, 'PDU', type);
  let vbIdx;
  if (h.num === 4) {
    const [ent, addr, gen, spec, ts] = ks;
    if (ent) pdu.children.push(node('enterprise', 'OID', decodeOID(bytes.subarray(ent.cs, ent.ce)), { raw: rng(ent.start, ent.end - ent.start), note: oidLabel(decodeOID(bytes.subarray(ent.cs, ent.ce))) }));
    if (addr) pdu.children.push(node('agent-addr', 'IpAddress', Array.from(bytes.subarray(addr.cs, addr.ce)).join('.'), { raw: rng(addr.start, addr.end - addr.start) }));
    if (gen) { const g = Number(intOf(bytes, gen)); pdu.children.push(node('generic-trap', 'INTEGER', String(g), { note: GENERIC_TRAP[g] })); }
    if (spec) pdu.children.push(node('specific-trap', 'INTEGER', intOf(bytes, spec).toString()));
    if (ts) pdu.children.push(snmpValue(bytes, ts, ctx)); if (ts) pdu.children[pdu.children.length - 1].key = 'time-stamp';
    vbIdx = 5;
  } else {
    const [rid, es, ei] = ks;
    if (rid) pdu.children.push(node('request-id', 'INTEGER', intOf(bytes, rid).toString(), { raw: rng(rid.start, rid.end - rid.start) }));
    if (h.num === 5) {
      if (es) pdu.children.push(node('non-repeaters', 'INTEGER', intOf(bytes, es).toString()));
      if (ei) pdu.children.push(node('max-repetitions', 'INTEGER', intOf(bytes, ei).toString()));
    } else {
      if (es) { const v = Number(intOf(bytes, es)); pdu.children.push(node('error-status', 'INTEGER', String(v), { note: ERR_STATUS[v], flag: v ? 'low' : undefined })); }
      if (ei) pdu.children.push(node('error-index', 'INTEGER', intOf(bytes, ei).toString()));
    }
    vbIdx = 3;
  }
  const vbl = ks[vbIdx];
  if (vbl) {
    const list = node('variable-bindings', 'SEQUENCE', undefined, { raw: rng(vbl.start, vbl.end - vbl.start), children: [] });
    for (const vb of kids(bytes, vbl)) {
      const [o, v] = kids(bytes, vb);
      const oid = o ? decodeOID(bytes.subarray(o.cs, o.ce)) : '?';
      const nd = node(oidLabel(oid) !== oid ? oidLabel(oid) : oid, 'varbind', oid, { raw: rng(vb.start, vb.end - vb.start), children: v ? [snmpValue(bytes, v, ctx)] : [] });
      list.children.push(nd);
    }
    list.note = list.children.length + ' bindings';
    pdu.children.push(list);
    sum(res, 'Bindings', list.children.length);
  }
  if (h.num === 3) finding(res, 'medium', 'SetRequest (write operation)', 'The message modifies agent state.', path);
  return pdu;
}

function snmpDetect(bytes) {
  if (!bytes || bytes.length < 10 || bytes[0] !== 0x30) return null;
  const top = readTLV(bytes, 0, bytes.length);
  if (!top || !top.constructed || top.end !== bytes.length) return null;
  if (derPlausibility(bytes, 20000).score < 0.5) return null;
  const ks = kids(bytes, top);
  if (ks.length < 3 || ks[0].tag !== 0x02) return null;
  const ver = Number(intOf(bytes, ks[0]));
  if ((ver === 0 || ver === 1) && ks[1].tag === 0x04 && ks[2].cls === 2 && ks[2].constructed && ks[2].num <= 8) {
    const first = readTLV(bytes, ks[2].cs, ks[2].ce);
    if (!first || first.tag !== (ks[2].num === 4 ? 0x06 : 0x02)) return null;
    return { top, ks, ver };
  }
  if (ver === 3 && ks[1].tag === 0x30 && ks.length >= 4) return { top, ks, ver };
  return null;
}

const snmpViewer = {
  id: 'snmp',
  label: 'SNMP message',
  group: 'Network auth',
  detect(bytes) { return snmpDetect(bytes) ? 0.85 : 0; },
  parse: safeParse('SNMP', (bytes) => {
    const res = result('SNMP message');
    const d = snmpDetect(bytes);
    const ctx = { warnings: res.warnings, count: 0, maxNodes: 2000000 };
    if (!d) { res.warnings.push('Not an SNMP message: expected SEQUENCE { INTEGER version, OCTET STRING community | SEQUENCE header, PDU }.'); return res; }
    res.ok = true;
    const { ks, ver, top } = d;
    const kidsOut = [node('version', 'INTEGER', String(ver), { raw: rng(ks[0].start, ks[0].end - ks[0].start), note: ver === 0 ? 'SNMPv1' : ver === 1 ? 'SNMPv2c' : 'SNMPv3' })];
    res.format = 'SNMP ' + (ver === 0 ? 'v1' : ver === 1 ? 'v2c' : 'v3');
    sum(res, 'Version', ver === 0 ? 'v1' : ver === 1 ? 'v2c' : 'v3');
    if (ver !== 3) {
      const comm = latin(bytes.subarray(ks[1].cs, ks[1].ce));
      const cn = node('community', 'OCTET STRING', comm, { raw: rng(ks[1].start, ks[1].end - ks[1].start), flag: 'medium' });
      kidsOut.push(cn);
      sum(res, 'Community', comm);
      finding(res, /^(public|private|community|manager|admin|cisco)$/i.test(comm) ? 'high' : 'medium', 'Community string in clear text', '"' + comm + '"' + (/^(public|private)$/i.test(comm) ? ' (default value)' : '') + '; SNMPv1/v2c have no encryption.', 'community');
      kidsOut.push(snmpPdu(bytes, ks[2], res, ctx, 'pdu'));
    } else {
      const [, hdr, secp, scoped] = ks;
      const hk = kids(bytes, hdr);
      const flags = hk[2] ? bytes[hk[2].cs] : 0;
      kidsOut.push(node('msgGlobalData', 'SEQUENCE', undefined, { raw: rng(hdr.start, hdr.end - hdr.start), children: [
        node('msgID', 'INTEGER', hk[0] ? intOf(bytes, hk[0]).toString() : ''),
        node('msgMaxSize', 'INTEGER', hk[1] ? intOf(bytes, hk[1]).toString() : ''),
        node('msgFlags', 'OCTET STRING', '0x' + flags.toString(16), { note: [flags & 1 ? 'auth' : 'noAuth', flags & 2 ? 'priv' : 'noPriv', flags & 4 ? 'reportable' : ''].filter(Boolean).join(', ') }),
        node('msgSecurityModel', 'INTEGER', hk[3] ? intOf(bytes, hk[3]).toString() : '', { note: hk[3] && Number(intOf(bytes, hk[3])) === 3 ? 'USM' : '' }),
      ] }));
      sum(res, 'Security', (flags & 1 ? 'auth' : 'noAuth') + (flags & 2 ? 'Priv' : 'NoPriv'));
      if (!(flags & 1)) finding(res, 'medium', 'SNMPv3 without authentication', 'noAuthNoPriv message.');
      if (secp && secp.tag === 0x04) {
        const inner = readTLV(bytes, secp.cs, secp.ce);
        if (inner) {
          const uk = kids(bytes, inner);
          const names = ['msgAuthoritativeEngineID', 'msgAuthoritativeEngineBoots', 'msgAuthoritativeEngineTime', 'msgUserName', 'msgAuthenticationParameters', 'msgPrivacyParameters'];
          const usm = node('usmSecurityParameters', 'SEQUENCE', undefined, { raw: rng(inner.start, inner.end - inner.start), children: uk.map((k, i) => {
            const c = bytes.subarray(k.cs, k.ce);
            const v = k.tag === 0x02 ? bigIntOf(c).toString() : i === 3 ? latin(c) : hexOf(c);
            return node(names[i] || 'field ' + i, k.tag === 0x02 ? 'INTEGER' : 'OCTET STRING', v, { raw: rng(k.start, k.end - k.start) });
          }) });
          kidsOut.push(usm);
          if (uk[3]) sum(res, 'User', latin(bytes.subarray(uk[3].cs, uk[3].ce)));
        }
      }
      if (scoped) {
        if (scoped.tag === 0x04) kidsOut.push(node('scopedPDU', 'encrypted', hexOf(bytes.subarray(scoped.cs, scoped.ce)), { raw: rng(scoped.start, scoped.end - scoped.start), note: (scoped.ce - scoped.cs) + ' bytes encrypted' }));
        else {
          const sk = kids(bytes, scoped);
          const sp = node('scopedPDU', 'SEQUENCE', undefined, { raw: rng(scoped.start, scoped.end - scoped.start), children: [
            node('contextEngineID', 'OCTET STRING', sk[0] ? hexOf(bytes.subarray(sk[0].cs, sk[0].ce)) : ''),
            node('contextName', 'OCTET STRING', sk[1] ? latin(bytes.subarray(sk[1].cs, sk[1].ce)) : ''),
          ] });
          if (sk[2]) sp.children.push(snmpPdu(bytes, sk[2], res, ctx, 'scopedPDU.pdu'));
          kidsOut.push(sp);
        }
      }
    }
    if (top.end !== bytes.length) res.warnings.push((bytes.length - top.end) + ' trailing bytes after the message.');
    res.tree.children = kidsOut;
    return res;
  }),
};

export const VIEWERS = [asn1Viewer, snmpViewer];

export const PARAMS = {
  viewersAsn1MaxNodes: { type: 'number', label: 'Node limit', description: 'Safety limit on decoded ASN.1 elements; a warning says when it triggers', default: 2000000 },
};

export const OPS = [
  { id: 'asn1_tree_view', name: 'ASN.1 Tree Viewer', category: 'key_format', func: viewerOp(asn1Viewer, 'ASN.1 Tree Viewer', (m) => ({ maxNodes: m })), params: ['viewersAsn1MaxNodes'] },
  { id: 'snmp_message_view', name: 'SNMP Message Viewer', category: 'networking', func: viewerOp(snmpViewer, 'SNMP Message Viewer'), params: [] },
];
