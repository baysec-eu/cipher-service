/**
 * Miscellaneous utility operations: date translation / delta / diff,
 * UNIX file-permission conversion, OID parse + DER encode/decode,
 * set operations and data statistics.
 *
 * Every function returns a STRING (the linear recipe path writes straight into
 * a textarea). Params arrive as strings from the dispatch layer and are coerced
 * defensively here.
 */

// ---------------------------------------------------------------------------
// Date / time
// ---------------------------------------------------------------------------

// ms between the Windows FILETIME epoch (1601-01-01) and the Unix epoch.
const FILETIME_EPOCH_DIFF_MS = 11644473600000;

function parseAnyDate(input) {
  const s = String(input).trim();
  if (!s) return new Date(NaN);
  if (/^\d{10}$/.test(s)) return new Date(parseInt(s, 10) * 1000);
  if (/^\d{13}$/.test(s)) return new Date(parseInt(s, 10));
  if (/^\d{16,19}$/.test(s)) {
    // Windows FILETIME: 100-ns intervals since 1601-01-01.
    const ms = Number(BigInt(s) / 10000n) - FILETIME_EPOCH_DIFF_MS;
    return new Date(ms);
  }
  return new Date(s);
}

function pad(n, len = 2) {
  return String(Math.abs(n)).padStart(len, '0');
}

const MONTHS = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];
const DAYS = ['Sun', 'Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat'];

// Shift a Date to a target timezone and return a struct of wall-clock fields
// (read via the UTC getters of the shifted Date).
function wallClock(date, tz) {
  const t = (tz || 'UTC').trim();
  if (t === 'local') {
    return {
      Y: date.getFullYear(), Mo: date.getMonth() + 1, D: date.getDate(),
      H: date.getHours(), Mi: date.getMinutes(), S: date.getSeconds(),
      MS: date.getMilliseconds(), dow: date.getDay(), offsetMin: -date.getTimezoneOffset()
    };
  }
  let offMin = 0;
  const m = /^([+-])(\d{2}):?(\d{2})$/.exec(t);
  if (m) offMin = (m[1] === '-' ? -1 : 1) * (parseInt(m[2], 10) * 60 + parseInt(m[3], 10));
  else if (!/^(utc|gmt|z)$/i.test(t)) offMin = ianaOffsetMin(date, t);
  const shifted = new Date(date.getTime() + offMin * 60000);
  return {
    Y: shifted.getUTCFullYear(), Mo: shifted.getUTCMonth() + 1, D: shifted.getUTCDate(),
    H: shifted.getUTCHours(), Mi: shifted.getUTCMinutes(), S: shifted.getUTCSeconds(),
    MS: shifted.getUTCMilliseconds(), dow: shifted.getUTCDay(), offsetMin: offMin
  };
}

// Offset (minutes east of UTC) of an IANA zone such as "Asia/Tokyo" at `date`,
// via Intl (handles DST). Throws a clear error for an unknown zone name.
function ianaOffsetMin(date, tz) {
  let parts;
  try {
    parts = new Intl.DateTimeFormat('en-US', {
      timeZone: tz, hourCycle: 'h23',
      year: 'numeric', month: '2-digit', day: '2-digit',
      hour: '2-digit', minute: '2-digit', second: '2-digit'
    }).formatToParts(date);
  } catch {
    throw new Error(`Unknown time zone "${tz}"; use UTC, local, +HH:MM or an IANA name like Europe/Warsaw`);
  }
  const get = (type) => parseInt(parts.find(p => p.type === type).value, 10);
  const wallUtc = Date.UTC(get('year'), get('month') - 1, get('day'), get('hour') % 24, get('minute'), get('second'));
  return Math.round((wallUtc - Math.floor(date.getTime() / 1000) * 1000) / 60000);
}

function offsetString(offMin) {
  if (offMin === 0) return 'Z';
  const sign = offMin < 0 ? '-' : '+';
  const a = Math.abs(offMin);
  return `${sign}${pad(Math.floor(a / 60))}:${pad(a % 60)}`;
}

function formatWithPattern(wc, pattern) {
  // Longest tokens first to avoid partial matches.
  return pattern
    .replace(/YYYY/g, pad(wc.Y, 4))
    .replace(/MMMM/g, MONTHS[wc.Mo - 1])
    .replace(/MMM/g, MONTHS[wc.Mo - 1])
    .replace(/MM/g, pad(wc.Mo))
    .replace(/DDDD/g, DAYS[wc.dow])
    .replace(/DD/g, pad(wc.D))
    .replace(/HH/g, pad(wc.H))
    .replace(/mm/g, pad(wc.Mi))
    .replace(/SSS/g, pad(wc.MS, 3))
    .replace(/ss/g, pad(wc.S))
    .replace(/ZZ/g, offsetString(wc.offsetMin));
}

/**
 * Translate a date/time to a target format and timezone.
 * @param {string} input        source date (ISO, RFC, UNIX s/ms, FILETIME, ...)
 * @param {string} targetFormat ISO | unix | unix_ms | filetime | rfc2822 | http | pattern string
 * @param {string} timezone     UTC (default) | local | +HH:MM / -HH:MM
 */
export function dateTranslate(input, targetFormat = 'ISO', timezone = 'UTC') {
  const date = parseAnyDate(input);
  if (isNaN(date.getTime())) return `Error: could not parse date "${String(input).trim()}"`;
  const fmt = (targetFormat || 'ISO').trim();
  const tz = String(timezone || 'UTC').trim() || 'UTC';
  let wc;
  try { wc = wallClock(date, tz); } catch (e) { return `Error: ${e.message}`; }

  switch (fmt.toLowerCase()) {
    case 'iso':
    case 'iso8601':
      // In UTC keep the canonical toISOString form; otherwise ISO 8601 with the zone offset.
      return wc.offsetMin === 0 && tz !== 'local' ? date.toISOString() : formatWithPattern(wc, 'YYYY-MM-DDTHH:mm:ss.SSSZZ');
    case 'unix':
    case 'unix_s':
      return String(Math.floor(date.getTime() / 1000));
    case 'unix_ms':
      return String(date.getTime());
    case 'filetime':
      return String(BigInt(date.getTime() + FILETIME_EPOCH_DIFF_MS) * 10000n);
    case 'rfc2822':
    case 'http':
      return date.toUTCString();
    default:
      return formatWithPattern(wc, fmt);
  }
}

const DELTA_UNIT_MS = {
  ms: 1, s: 1000, sec: 1000, second: 1000, seconds: 1000,
  m: 60000, min: 60000, minute: 60000, minutes: 60000,
  h: 3600000, hour: 3600000, hours: 3600000,
  d: 86400000, day: 86400000, days: 86400000,
  w: 604800000, week: 604800000, weeks: 604800000
};

/**
 * Add or subtract a duration from a date. Spec is one or more signed terms,
 * e.g. "+1d -2h 30m" or "1 year 2 months". Calendar units (year/month) honour
 * month lengths; the rest are fixed millisecond amounts.
 * @param {string} input source date
 * @param {string} delta duration spec
 */
export function dateDelta(input, delta = '') {
  const date = parseAnyDate(input);
  if (isNaN(date.getTime())) return `Error: could not parse date "${String(input).trim()}"`;
  const spec = String(delta || '').trim();
  if (!spec) return date.toISOString();

  let ms = date.getTime();
  let years = 0;
  let months = 0;
  const re = /([+-]?\d+(?:\.\d+)?)\s*(ms|milliseconds?|seconds?|sec|minutes?|min|hours?|days?|weeks?|months?|mo|years?|yr|[smhdwy])/gi;
  let match;
  let matched = false;
  while ((match = re.exec(spec)) !== null) {
    matched = true;
    const value = parseFloat(match[1]);
    const unit = match[2].toLowerCase();
    if (unit === 'y' || unit === 'yr' || unit.startsWith('year')) {
      years += value;
    } else if (unit === 'mo' || unit === 'month' || unit === 'months') {
      months += value;
    } else {
      const key = DELTA_UNIT_MS[unit] !== undefined ? unit : unit.replace(/s$/, '');
      const mult = DELTA_UNIT_MS[unit] !== undefined ? DELTA_UNIT_MS[unit] : DELTA_UNIT_MS[key];
      if (mult === undefined) return `Error: unknown duration unit "${match[2]}"`;
      ms += value * mult;
    }
  }
  if (!matched) return `Error: could not parse duration "${spec}"`;

  let out = new Date(ms);
  if (years || months) {
    const totalMonths = out.getUTCFullYear() * 12 + out.getUTCMonth() + Math.round(years * 12) + Math.round(months);
    const y = Math.floor(totalMonths / 12);
    const mo = ((totalMonths % 12) + 12) % 12;
    const day = Math.min(out.getUTCDate(), daysInMonth(y, mo));
    out = new Date(Date.UTC(y, mo, day, out.getUTCHours(), out.getUTCMinutes(), out.getUTCSeconds(), out.getUTCMilliseconds()));
  }
  return out.toISOString();
}

function daysInMonth(year, monthZeroBased) {
  return new Date(Date.UTC(year, monthZeroBased + 1, 0)).getUTCDate();
}

/**
 * Difference between two dates (input = first, param = second). Reports total
 * magnitudes and a human-readable breakdown.
 * @param {string} input source date
 * @param {string} other second date
 */
export function dateDiff(input, other = '') {
  const a = parseAnyDate(input);
  const b = parseAnyDate(other);
  if (isNaN(a.getTime())) return `Error: could not parse first date "${String(input).trim()}"`;
  if (isNaN(b.getTime())) return `Error: could not parse second date "${String(other).trim()}"`;

  const diffMs = b.getTime() - a.getTime();
  const abs = Math.abs(diffMs);
  const divisions = [
    ['weeks', 604800000], ['days', 86400000], ['hours', 3600000],
    ['minutes', 60000], ['seconds', 1000], ['milliseconds', 1]
  ];
  const breakdown = [];
  let rem = abs;
  for (const [name, unit] of divisions) {
    const count = Math.floor(rem / unit);
    if (count > 0) { breakdown.push(`${count} ${name}`); rem -= count * unit; }
  }
  const lines = [
    `from:          ${a.toISOString()}`,
    `to:            ${b.toISOString()}`,
    `direction:     ${diffMs < 0 ? 'backwards (second is earlier)' : 'forwards'}`,
    `milliseconds:  ${abs}`,
    `seconds:       ${(abs / 1000).toFixed(3)}`,
    `minutes:       ${(abs / 60000).toFixed(4)}`,
    `hours:         ${(abs / 3600000).toFixed(4)}`,
    `days:          ${(abs / 86400000).toFixed(4)}`,
    `breakdown:     ${breakdown.length ? breakdown.join(', ') : '0'}`
  ];
  return lines.join('\n');
}

// ---------------------------------------------------------------------------
// UNIX file permissions
// ---------------------------------------------------------------------------

const RWX = ['---', '--x', '-w-', '-wx', 'r--', 'r-x', 'rw-', 'rwx'];

function octalToSymbolic(oct) {
  let special = 0;
  let perms = oct;
  if (oct.length === 4) { special = parseInt(oct[0], 8); perms = oct.slice(1); }
  perms = perms.padStart(3, '0');
  const sym = perms.split('').map((c) => RWX[parseInt(c, 8)]);
  if (special & 4) sym[0] = sym[0].slice(0, 2) + (sym[0][2] === 'x' ? 's' : 'S');
  if (special & 2) sym[1] = sym[1].slice(0, 2) + (sym[1][2] === 'x' ? 's' : 'S');
  if (special & 1) sym[2] = sym[2].slice(0, 2) + (sym[2][2] === 'x' ? 't' : 'T');
  return sym.join('');
}

function symbolicToOctal(symIn) {
  let s = symIn;
  if (s.length === 10) s = s.slice(1); // drop leading file-type char
  if (s.length !== 9) throw new Error('symbolic permissions must be 9 chars (rwxrwxrwx)');
  let special = 0;
  const digits = [];
  for (let g = 0; g < 3; g++) {
    const chunk = s.slice(g * 3, g * 3 + 3);
    let val = 0;
    if (chunk[0] === 'r') val += 4;
    if (chunk[1] === 'w') val += 2;
    const x = chunk[2];
    if (x === 'x') val += 1;
    else if (x === 's' || x === 't') { val += 1; special += g === 2 ? 1 : (g === 0 ? 4 : 2); }
    else if (x === 'S' || x === 'T') { special += g === 2 ? 1 : (g === 0 ? 4 : 2); }
    digits.push(val);
  }
  return (special ? String(special) : '') + digits.join('');
}

function permMeaning(sym) {
  const who = ['owner', 'group', 'others'];
  const out = [];
  for (let g = 0; g < 3; g++) {
    const chunk = sym.slice(g * 3, g * 3 + 3);
    const can = [];
    if (chunk[0] === 'r') can.push('read');
    if (chunk[1] === 'w') can.push('write');
    if (chunk[2] === 'x' || chunk[2] === 's' || chunk[2] === 't') can.push('execute');
    out.push(`${who[g]}: ${can.length ? can.join(', ') : 'none'}`);
  }
  return out.join('; ');
}

/**
 * Convert UNIX permissions between octal and symbolic, with a plain meaning.
 * Auto-detects direction; octal (e.g. 0755) <-> symbolic (rwxr-xr-x).
 * @param {string} input
 * @param {string} permMode auto | octal | symbolic (forces the input kind)
 */
export function parseUnixPermissions(input, permMode = 'auto') {
  const s = String(input).trim();
  if (!s) return 'Error: no permissions provided';
  const mode = (permMode || 'auto').toLowerCase();
  const isOctal = mode === 'octal' || (mode === 'auto' && /^[0-7]{3,4}$/.test(s));
  const isSym = mode === 'symbolic' || (mode === 'auto' && /^[rwxsStTl-]{9,10}$/.test(s));

  try {
    if (isOctal) {
      if (!/^[0-7]{3,4}$/.test(s)) throw new Error('not valid octal (expect 3-4 octal digits)');
      const sym = octalToSymbolic(s);
      const octal = (s.length === 4 ? s : '0' + s.padStart(3, '0'));
      return [`octal:     ${octal}`, `symbolic:  ${sym}`, `meaning:   ${permMeaning(sym)}`].join('\n');
    }
    if (isSym) {
      const oct = symbolicToOctal(s);
      const sym = s.length === 10 ? s.slice(1) : s;
      return [`symbolic:  ${s}`, `octal:     ${oct.length === 4 ? oct : '0' + oct.padStart(3, '0')}`, `meaning:   ${permMeaning(sym)}`].join('\n');
    }
    return `Error: input is neither octal (0755) nor symbolic (rwxr-xr-x): "${s}"`;
  } catch (e) {
    return `Error: ${e.message}`;
  }
}

// ---------------------------------------------------------------------------
// OID: parse / DER encode / DER decode
// ---------------------------------------------------------------------------

const OID_NAMES = {
  '1.2.840.113549.1.1.1': 'rsaEncryption',
  '1.2.840.113549.1.1.5': 'sha1WithRSAEncryption',
  '1.2.840.113549.1.1.11': 'sha256WithRSAEncryption',
  '1.2.840.113549.1.1.12': 'sha384WithRSAEncryption',
  '1.2.840.113549.1.1.13': 'sha512WithRSAEncryption',
  '1.2.840.10040.4.1': 'dsa',
  '1.2.840.10045.2.1': 'ecPublicKey',
  '1.2.840.10045.4.3.2': 'ecdsaWithSHA256',
  '1.2.840.10045.3.1.7': 'prime256v1 (P-256)',
  '1.3.132.0.34': 'secp384r1 (P-384)',
  '1.3.132.0.35': 'secp521r1 (P-521)',
  '1.3.101.112': 'Ed25519',
  '1.3.101.113': 'Ed448',
  '1.3.101.110': 'X25519',
  '1.3.101.111': 'X448',
  '1.2.840.113549.2.5': 'md5',
  '1.3.14.3.2.26': 'sha1',
  '2.16.840.1.101.3.4.2.1': 'sha256',
  '2.16.840.1.101.3.4.2.2': 'sha384',
  '2.16.840.1.101.3.4.2.3': 'sha512',
  '2.5.4.3': 'commonName (CN)',
  '2.5.4.6': 'countryName (C)',
  '2.5.4.10': 'organizationName (O)',
  '2.5.4.11': 'organizationalUnitName (OU)',
  '2.5.29.17': 'subjectAltName',
  '2.5.29.19': 'basicConstraints',
  '2.5.29.15': 'keyUsage',
  '2.5.29.37': 'extKeyUsage',
  '1.3.6.1.5.5.7.1.1': 'authorityInfoAccess',
  '1.3.6.1.4.1': 'iso.org.dod.internet.private.enterprise'
};

function encodeBase128(num) {
  let v = BigInt(num);
  if (v < 0n) throw new Error('OID arc cannot be negative');
  const stack = [Number(v & 0x7fn)];
  v >>= 7n;
  while (v > 0n) { stack.unshift(Number(v & 0x7fn) | 0x80); v >>= 7n; }
  return stack;
}

function oidToDerBytes(dotted) {
  const arcs = dotted.trim().split('.').map((x) => {
    if (!/^\d+$/.test(x)) throw new Error(`invalid OID arc "${x}"`);
    return BigInt(x);
  });
  if (arcs.length < 2) throw new Error('OID needs at least two arcs');
  if (arcs[0] > 2n) throw new Error('first OID arc must be 0, 1 or 2');
  if (arcs[0] < 2n && arcs[1] > 39n) throw new Error('second arc must be <= 39 when first arc is 0 or 1');
  const body = [Number(arcs[0] * 40n + arcs[1])];
  for (let i = 2; i < arcs.length; i++) body.push(...encodeBase128(arcs[i]));
  return body;
}

function derLength(len) {
  if (len < 0x80) return [len];
  const bytes = [];
  let v = len;
  while (v > 0) { bytes.unshift(v & 0xff); v >>= 8; }
  return [0x80 | bytes.length, ...bytes];
}

function toHex(bytes) {
  return bytes.map((b) => b.toString(16).padStart(2, '0')).join('').toUpperCase();
}

/**
 * Encode a dotted OID to its DER TLV (tag 0x06), returned as hex.
 */
export function oidEncode(input) {
  try {
    const body = oidToDerBytes(String(input).trim());
    const tlv = [0x06, ...derLength(body.length), ...body];
    return toHex(tlv);
  } catch (e) {
    return `Error: ${e.message}`;
  }
}

function parseHexBytes(hex) {
  const clean = hex.replace(/[^0-9a-fA-F]/g, '');
  if (clean.length % 2 !== 0) throw new Error('hex has odd length');
  const out = [];
  for (let i = 0; i < clean.length; i += 2) out.push(parseInt(clean.slice(i, i + 2), 16));
  return out;
}

function derBytesToOid(body) {
  if (body.length === 0) throw new Error('empty OID body');
  const first = body[0];
  const arcs = [Math.floor(first / 40) > 2 ? 2 : Math.floor(first / 40)];
  arcs.push(first - arcs[0] * 40);
  let acc = 0n;
  for (let i = 1; i < body.length; i++) {
    acc = (acc << 7n) | BigInt(body[i] & 0x7f);
    if ((body[i] & 0x80) === 0) { arcs.push(acc.toString()); acc = 0n; }
  }
  return arcs.join('.');
}

/**
 * Decode a DER OID (hex, with or without the 0x06 tag/length wrapper) to dotted.
 */
export function oidDecode(input) {
  try {
    let bytes = parseHexBytes(String(input).trim());
    if (bytes.length >= 2 && bytes[0] === 0x06) {
      // strip tag + length
      let idx = 1;
      let len = bytes[idx++];
      if (len & 0x80) { const n = len & 0x7f; len = 0; for (let k = 0; k < n; k++) len = (len << 8) | bytes[idx++]; }
      bytes = bytes.slice(idx, idx + len);
    }
    return derBytesToOid(bytes);
  } catch (e) {
    return `Error: ${e.message}`;
  }
}

/**
 * Parse a dotted OID: resolve a friendly name (when known) and show its DER.
 */
export function parseOid(input) {
  const dotted = String(input).trim();
  try {
    const der = oidEncode(dotted);
    if (der.startsWith('Error')) return der;
    const name = OID_NAMES[dotted] || '(unknown / not in local catalogue)';
    return [`oid:   ${dotted}`, `name:  ${name}`, `der:   ${der}`].join('\n');
  } catch (e) {
    return `Error: ${e.message}`;
  }
}

// ---------------------------------------------------------------------------
// Set operations
// ---------------------------------------------------------------------------

function toLines(text) {
  return String(text).split('\n').map((l) => l.replace(/\r$/, '')).filter((l) => l.length > 0);
}

/**
 * Set algebra over two newline-delimited line-sets (input = A, param = B).
 * @param {string} input         set A (one item per line)
 * @param {string} setOperation  union | intersection | difference | symmetric_difference
 * @param {string} setB          set B (one item per line)
 */
export function setOps(input, setOperation = 'union', setB = '') {
  const a = toLines(input);
  const b = toLines(setB);
  const setA = new Set(a);
  const setBset = new Set(b);
  const op = (setOperation || 'union').toLowerCase();
  let result;
  switch (op) {
    case 'union': {
      result = [];
      const seen = new Set();
      for (const x of [...a, ...b]) if (!seen.has(x)) { seen.add(x); result.push(x); }
      break;
    }
    case 'intersection':
      result = [...new Set(a)].filter((x) => setBset.has(x));
      break;
    case 'difference':
      result = [...new Set(a)].filter((x) => !setBset.has(x));
      break;
    case 'symmetric_difference':
      result = [
        ...[...new Set(a)].filter((x) => !setBset.has(x)),
        ...[...new Set(b)].filter((x) => !setA.has(x))
      ];
      break;
    default:
      return `Error: unknown set operation "${setOperation}"`;
  }
  return result.join('\n');
}

// ---------------------------------------------------------------------------
// Data statistics
// ---------------------------------------------------------------------------

/**
 * Compute statistics over the input. In numeric mode, parses numbers and reports
 * count/sum/mean/median/stdev/min/max; otherwise reports line/word/char counts
 * and a frequency table of the most common lines.
 * @param {string} input
 * @param {string} statMode auto | numeric | lines
 */
export function statistics(input, statMode = 'auto') {
  const text = String(input);
  const tokens = text.split(/[\s,;]+/).filter((t) => t.length > 0);
  const numbers = tokens.map(Number).filter((n) => Number.isFinite(n));
  const mode = (statMode || 'auto').toLowerCase();
  const numeric = mode === 'numeric' || (mode === 'auto' && tokens.length > 0 && numbers.length === tokens.length);

  if (numeric) {
    if (numbers.length === 0) return 'Error: no numeric values found';
    const n = numbers.length;
    const sorted = [...numbers].sort((x, y) => x - y);
    const sum = numbers.reduce((s, x) => s + x, 0);
    const mean = sum / n;
    const median = n % 2 ? sorted[(n - 1) / 2] : (sorted[n / 2 - 1] + sorted[n / 2]) / 2;
    const variance = numbers.reduce((s, x) => s + (x - mean) ** 2, 0) / n;
    const sampleVar = n > 1 ? numbers.reduce((s, x) => s + (x - mean) ** 2, 0) / (n - 1) : 0;
    return [
      `count:          ${n}`,
      `sum:            ${sum}`,
      `mean:           ${mean}`,
      `median:         ${median}`,
      `min:            ${sorted[0]}`,
      `max:            ${sorted[n - 1]}`,
      `range:          ${sorted[n - 1] - sorted[0]}`,
      `variance (pop): ${variance}`,
      `stdev (pop):    ${Math.sqrt(variance)}`,
      `stdev (sample): ${Math.sqrt(sampleVar)}`
    ].join('\n');
  }

  // Line / frequency mode.
  const lines = text.split('\n');
  const nonEmpty = lines.filter((l) => l.trim().length > 0);
  const words = text.split(/\s+/).filter((w) => w.length > 0);
  const freq = new Map();
  for (const l of nonEmpty) freq.set(l, (freq.get(l) || 0) + 1);
  const top = [...freq.entries()].sort((a, b) => b[1] - a[1]).slice(0, 10);
  const lineParts = [
    `lines:          ${lines.length}`,
    `non-empty:      ${nonEmpty.length}`,
    `words:          ${words.length}`,
    `characters:     ${text.length}`,
    `unique lines:   ${freq.size}`
  ];
  if (top.length) {
    lineParts.push('most frequent lines:');
    for (const [line, count] of top) lineParts.push(`  ${count} x  ${line}`);
  }
  return lineParts.join('\n');
}
