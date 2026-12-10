// = (rest.match(/\|(.*)\|\s*$/) || [])[1] without the quadratic backtracking: text between the first '|'
// (on the last line-terminator-free stretch) and the final '|' that is followed only by whitespace.
function barDelimitedTail(r) {
  const e = r.trimEnd().length;
  if (e < 2 || r.charCodeAt(e - 1) !== 124) return null;
  let lt = -1;
  for (let k = e - 2; k >= 0; k--) { const c = r.charCodeAt(k); if (c === 10 || c === 13 || c === 0x2028 || c === 0x2029) { lt = k; break; } }
  const i = r.indexOf('|', lt + 1);
  if (i < 0 || i >= e - 1) return null;
  return r.slice(i + 1, e - 1);
}

export function decodeXxd(input, strict = false, ignoreOffset = false) {
  if (!input) return '';
  
  try {
    const lines = input.split('\n').filter(line => line.trim());
    const hexBytes = [];
    
    for (const line of lines) {
      let hexPart = line.trim();
      
      // Skip empty lines
      if (!hexPart) continue;
      
      // Remove offset if present (format: 00000000: )
      if (!ignoreOffset && hexPart.match(/^[0-9a-fA-F]{8}:\s*/)) {
        hexPart = hexPart.replace(/^[0-9a-fA-F]{8}:\s*/, '');
      }
      
      // Remove ASCII part if present (everything after double space)
      const doubleSpaceIndex = hexPart.indexOf('  ');
      if (doubleSpaceIndex !== -1) {
        hexPart = hexPart.substring(0, doubleSpaceIndex);
      }
      
      // Extract hex bytes (handle various spacing formats)
      const hexMatches = hexPart.match(/[0-9a-fA-F]{2}/g);
      if (hexMatches) {
        hexBytes.push(...hexMatches);
      } else if (strict) {
        throw new Error(`Invalid hex format in line: ${line}`);
      }
    }
    
    // Convert hex bytes to binary data
    const bytes = new Uint8Array(hexBytes.length);
    for (let i = 0; i < hexBytes.length; i++) {
      bytes[i] = parseInt(hexBytes[i], 16);
    }
    
    // Convert to string
    return new TextDecoder().decode(bytes);
  } catch (error) {
    throw new Error(`XXD decode error: ${error.message}`);
  }
};

// ---------------------------------------------------------------------------
// parse_hexdump: xxd, hexdump -C, hexdump (16-bit words), od (octal words,
// -x hex words, -t x1 / -b bytes, -c characters) and plain hex. The format is
// auto-detected unless a known one is forced; unknown values mean auto.
// ---------------------------------------------------------------------------
const FORCED_FORMATS = {
  xxd: 'xxd',
  hexdump: 'hexdump', 'hexdump-c': 'hexdump_c', hexdump_c: 'hexdump_c', canonical: 'hexdump_c',
  od: 'od',
};

const OD_ESCAPES = { '\\0': 0, '\\a': 7, '\\b': 8, '\\f': 12, '\\n': 10, '\\r': 13, '\\t': 9, '\\v': 11 };

function detectHexdumpFormat(lines) {
  const first = lines.find(l => l.trim() && l.trim() !== '*') || '';
  if (/^\s*[0-9a-fA-F]+:\s/.test(first)) return 'xxd';
  if (/^[0-9a-fA-F]{6,16}\s+([0-9a-fA-F]{2}\s+)+.*\|.*\|\s*$/.test(first)) return 'hexdump_c';
  if (/^[0-9a-fA-F]{6,16}(\s+[0-9a-fA-F]{2,8})+\s*$/.test(first) || /^[0-7]{6,16}\s{2,}(\S{1,3}\s+)*\S{1,3}\s*$/.test(first)) {
    // od -c lines contain non-hex single characters / escapes
    const rest = first.replace(/^[0-9a-fA-F]+/, '');
    if (/^(\s+([0-9a-fA-F]{2}|[0-9a-fA-F]{4}|[0-7]{3}|[0-7]{6}))+\s*$/.test(rest)) return 'offset_words';
    return 'od_c';
  }
  if (/^[0-7]{6,16}\s{2,}/.test(first)) return 'od_c';
  return 'plain';
}

function tokensToBytes(tokens) {
  const out = [];
  for (const t of tokens) {
    if (/^[0-7]{6}$/.test(t) && !/[89a-fA-F]/.test(t) && t.length === 6) {
      const w = parseInt(t, 8); out.push(w & 0xff, (w >> 8) & 0xff); // od default: octal LE words
    } else if (/^[0-9a-fA-F]{4}$/.test(t)) {
      const w = parseInt(t, 16); out.push(w & 0xff, (w >> 8) & 0xff); // hexdump / od -x: LE words
    } else if (/^[0-7]{3}$/.test(t)) {
      out.push(parseInt(t, 8)); // od -b
    } else if (/^[0-9a-fA-F]{2}$/.test(t)) {
      out.push(parseInt(t, 16));
    }
  }
  return out;
}

function parseOdCharLine(line, offLen) {
  // od -c: right-aligned 4-character fields after the offset; a blank field is a space.
  const body = line.slice(offLen);
  const m = body.match(/\S/);
  if (!m) return [];
  let tokEnd = m.index;
  while (tokEnd + 1 < body.length && body[tokEnd + 1] !== ' ') tokEnd++;
  const out = [];
  for (let end = tokEnd; end < body.length; end += 4) {
    const field = body.slice(Math.max(0, end - 3), end + 1).trim();
    if (field === '') out.push(32);
    else if (OD_ESCAPES[field] !== undefined) out.push(OD_ESCAPES[field]);
    else if (/^[0-7]{3}$/.test(field)) out.push(parseInt(field, 8));
    else for (const b of new TextEncoder().encode(field)) out.push(b);
  }
  return out;
}

function parseOffsetLines(lines, fmt) {
  // -> [{ offset: string, bytes: number[] } | { star: true } | { offset, end: true }]
  const rows = [];
  for (const raw of lines) {
    const line = raw.replace(/\r$/, '');
    if (!line.trim()) continue;
    if (line.trim() === '*') { rows.push({ star: true }); continue; }
    if (fmt === 'xxd') {
      const m = line.match(/^\s*([0-9a-fA-F]+):\s?(.*)$/);
      if (!m) continue;
      const hexArea = m[2].split(/\s{2,}/)[0];
      const bytes = (hexArea.replace(/\s+/g, '').match(/[0-9a-fA-F]{2}/g) || []).map(h => parseInt(h, 16));
      rows.push({ offset: m[1], bytes, ascii: bytes.length ? m[2].slice(-bytes.length) : '' });
      continue;
    }
    const om = line.match(/^\s*([0-9a-fA-F]+)/);
    if (!om) continue;
    const rest = line.slice(om[0].length);
    if (!rest.trim()) { rows.push({ offset: om[1], end: true }); continue; }
    if (fmt === 'hexdump_c') {
      const bar = rest.indexOf('|');
      const hexArea = bar >= 0 ? rest.slice(0, bar) : rest;
      const bytes = (hexArea.match(/\b[0-9a-fA-F]{2}\b/g) || []).map(h => parseInt(h, 16));
      const am = barDelimitedTail(rest);
      rows.push({ offset: om[1], bytes, ascii: am !== null ? am : '' });
    } else if (fmt === 'od_c') {
      rows.push({ offset: om[1], bytes: parseOdCharLine(line, om[0].length) });
    } else {
      rows.push({ offset: om[1], bytes: tokensToBytes(rest.trim().split(/\s+/)) });
    }
  }
  return rows;
}

function pickRadix(rows, fmt, lines) {
  if (fmt === 'xxd' || fmt === 'hexdump_c') return 16;
  const offsets = rows.filter(r => !r.star).map(r => r.offset);
  if (offsets.some(o => /[89a-fA-F]/.test(o))) return 16;
  if (offsets.length && offsets.every(o => o.length === 6)) return 16; // od -A x
  let score16 = 0, score8 = 0;
  for (let i = 0; i + 1 < rows.length; i++) {
    const a = rows[i], b = rows[i + 1];
    if (a.star || b.star || a.end || b.end) continue;
    const n = a.bytes.length;
    if (parseInt(b.offset, 16) - parseInt(a.offset, 16) === n) score16++;
    if (parseInt(b.offset, 8) - parseInt(a.offset, 8) === n) score8++;
  }
  if (score16 !== score8) return score16 > score8 ? 16 : 8;
  // No evidence: BSD/util-linux hexdump (single-spaced 4-hex words) uses hex
  // offsets, od uses octal offsets.
  const first = lines.find(l => l.trim() && l.trim() !== '*') || '';
  return /^[0-9a-fA-F]+( [0-9a-fA-F]{4})+\s*$/.test(first) ? 16 : 8;
}

function assembleRows(rows, radix) {
  const out = [];
  let prev = null;
  let pendingStar = false;
  let total = null;
  for (const r of rows) {
    if (r.star) { pendingStar = true; continue; }
    const off = parseInt(r.offset, radix);
    if (pendingStar && prev && prev.length) {
      while (out.length + prev.length <= off) out.push(...prev);
      pendingStar = false;
    }
    if (r.end) { total = off; continue; }
    if (Number.isFinite(off) && off > out.length && prev === null && out.length === 0) {
      // dump does not start at 0 (e.g. xxd -s): keep bytes relative to the first line
    }
    out.push(...r.bytes);
    prev = r.bytes;
  }
  if (total !== null && Number.isFinite(total)) {
    const base = rows.find(r => !r.star && !r.end);
    const start = base ? parseInt(base.offset, radix) || 0 : 0;
    const len = total - start;
    if (len >= 0 && len < out.length) out.length = len; // drop word padding
  }
  return out;
}

function parsePlainHex(text) {
  let cleaned = text.replace(/0x/gi, '').replace(/\\x/gi, '').replace(/[\s:,;\-_.]+/g, '');
  const bad = cleaned.match(/[^0-9a-fA-F]/g);
  if (bad) throw new Error(`Could not detect a hexdump format and the input is not plain hex (${bad.length} non-hex character(s), first "${bad[0]}")`);
  let note = '';
  if (cleaned.length % 2) { note = 'odd number of hex digits; the last nibble was ignored'; cleaned = cleaned.slice(0, -1); }
  return { bytes: (cleaned.match(/../g) || []).map(h => parseInt(h, 16)), note };
}

export function parseHexdump(input, format = 'auto', extractHex = true, extractAscii = false) {
  const text = typeof input === 'string' ? input : String(input ?? '');
  if (!text.trim()) return '';
  const lines = text.split('\n');

  let fmt = FORCED_FORMATS[String(format || '').toLowerCase()] || 'auto';
  if (fmt === 'hexdump' || fmt === 'od') fmt = 'offset_words';
  const detected = detectHexdumpFormat(lines);
  if (fmt === 'auto') fmt = detected;
  else if (fmt === 'offset_words' && detected === 'od_c') fmt = 'od_c';

  let bytes = [];
  let ascii = '';
  if (fmt === 'plain') {
    bytes = parsePlainHex(text).bytes;
  } else {
    let rows = parseOffsetLines(lines, fmt);
    if (!rows.some(r => r.bytes && r.bytes.length) && fmt !== detected) {
      fmt = detected; // forced format did not match: fall back to auto-detection
      rows = fmt === 'plain' ? [] : parseOffsetLines(lines, fmt);
      if (fmt === 'plain') bytes = parsePlainHex(text).bytes;
    }
    if (rows.length) bytes = assembleRows(rows, pickRadix(rows, fmt, lines));
    ascii = rows.filter(r => r.ascii !== undefined).map(r => r.ascii).join('');
  }

  if (extractHex === false || extractHex === 'false') {
    if (extractAscii === true || extractAscii === 'true') return ascii;
    return bytes.map(b => b.toString(16).padStart(2, '0')).join('');
  }
  return new TextDecoder().decode(new Uint8Array(bytes));
}
