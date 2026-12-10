/**
 * Timestamp formats: convert between many epoch / tick / serial formats and
 * identify what an unknown number, hex string or ID most plausibly encodes.
 *
 * Internally every instant is a BigInt count of nanoseconds since
 * 1970-01-01T00:00:00Z. Output is always UTC; formats that store wall-clock
 * time without a zone (FAT/DOS, SYSTEMTIME, OLE/Excel serials, HFS+ local
 * dates) are shown as if that wall-clock time were UTC, and say so.
 */

import { toBytes } from '../binary/binUtils.js';
import { trimEndSet } from '../util/trimEnd.js';

const NS = 1000000000n;
const MS_NS = 1000000n;
const US_NS = 1000n;
const DAY_NS = 86400n * NS;

// Epoch offsets in seconds relative to 1970-01-01
const EPOCH = {
  win1601: -11644473600n,
  ad0001: -62135596800n,
  greg1582: -12219292800n,
  cocoa2001: 978307200n,
  hfs1904: -2082844800n,
  ntp1900: -2208988800n,
  ntp2036: 2085978496n, // 1900 + 2^32 s
  gps1980: 315964800n,
  ole1899: -2209161600n, // 1899-12-30
  excel1904: -2082844800n,
  ksuid: 1400000000n,
};

// GPS - UTC leap second offsets: [unix seconds when it took effect, offset]
const GPS_LEAPS = [
  [362793600, 1], [394329600, 2], [425865600, 3], [489024000, 4], [567993600, 5], [631152000, 6], [662688000, 7], [709948800, 8],
  [741484800, 9], [773020800, 10], [820454400, 11], [867715200, 12], [915148800, 13], [1136073600, 14], [1230768000, 15],
  [1341100800, 16], [1435708800, 17], [1483228800, 18],
];
function gpsLeapAtUtc(unixSec) { let o = 0; for (const [t, v] of GPS_LEAPS) if (unixSec >= t) o = v; return o; }
function gpsLeapAtGps(gpsUnixSec) { let o = 0; for (const [t, v] of GPS_LEAPS) if (gpsUnixSec - v >= t) o = v; return o; }

// ---------------------------------------------------------------------------
// helpers
// ---------------------------------------------------------------------------
const MIN_MS = -8640000000000000n, MAX_MS = 8640000000000000n;
const divFloor = (a, b) => { const q = a / b; return (a % b !== 0n && (a < 0n) !== (b < 0n)) ? q - 1n : q; };
const modPos = (a, b) => ((a % b) + b) % b;

/** ISO-8601 UTC string with up to nanosecond precision (trailing zeros trimmed). */
export function isoFromNs(ns) {
  const ms = divFloor(ns, MS_NS);
  if (ms < MIN_MS || ms > MAX_MS) return null;
  const d = new Date(Number(ms));
  const sub = modPos(ns, NS); // 0..1e9-1
  let frac = sub.toString().padStart(9, '0');
  frac = trimEndSet(frac, '0');
  const base = d.toISOString().replace(/\.\d{3}Z$/, '');
  return base + (frac ? '.' + frac : '') + 'Z';
}
function yearOf(ns) { const ms = divFloor(ns, MS_NS); if (ms < MIN_MS || ms > MAX_MS) return null; return new Date(Number(ms)).getUTCFullYear(); }

/** Normalise number text: digit separators removed, a single decimal comma accepted, 0x hex converted to decimal. */
function normNum(s) {
  let t = String(s).trim().replace(/[_\s\u00a0\u2009\u202f']/g, '');
  if (/^[+-]?\d+,\d+$/.test(t)) t = t.replace(',', '.');
  if (/^[+-]?0x[0-9a-f]+$/i.test(t)) { const neg = t[0] === '-'; const v = BigInt(t.replace(/^[+-]/, '')); t = (neg ? '-' : '') + v.toString(); }
  return t;
}
/** Parse decimal (with optional fraction / exponent) into { int: BigInt, num: Number, isInt }. */
function parseNumber(s) {
  const t = String(s).trim().replace(/[_\u00a0\u2009\u202f']/g, '').replace(/^([+-]?\d+),(\d+)$/, '$1.$2');
  if (/^[+-]?0x[0-9a-f]+$/i.test(t)) { const neg = t.startsWith('-'); const v = BigInt(t.replace(/^[+-]/, '')); return { int: neg ? -v : v, num: Number(neg ? -v : v), isInt: true }; }
  if (/^[+-]?\d+$/.test(t)) { const v = BigInt(t); return { int: v, num: Number(v), isInt: true }; }
  if (/^[+-]?(\d+\.?\d*|\.\d+)(e[+-]?\d+)?$/i.test(t)) { const n = Number(t); return { int: BigInt(Math.trunc(n)), num: n, isInt: false, text: t }; }
  return null;
}
/** Decimal string -> BigInt scaled by 10^digits (exact for decimal input). */
function scaledDecimal(text, digits) {
  const m = normNum(text).match(/^([+-]?)(\d*)(?:\.(\d*))?(?:e([+-]?\d+))?$/i);
  if (!m) return null;
  const sign = m[1] === '-' ? -1n : 1n;
  let intPart = m[2] || '0', frac = m[3] || '';
  let exp = m[4] ? parseInt(m[4], 10) : 0;
  let digitsStr = intPart + frac;
  let scale = digits - frac.length + exp;
  let v = BigInt(digitsStr || '0');
  if (scale >= 0) v *= 10n ** BigInt(scale); else v = v / 10n ** BigInt(-scale);
  return sign * v;
}

// ---------------------------------------------------------------------------
// numeric formats: value (string) <-> ns
// ---------------------------------------------------------------------------
// Each format: toNs(text) -> { ns, note? } | null ; fromNs(ns) -> string
const linear = (unitNs, epochSec, fracDigits) => ({
  toNs: (t) => { const v = scaledDecimal(t, fracDigits); if (v === null) return null; return { ns: v * unitNs / 10n ** BigInt(fracDigits) + epochSec * NS }; },
  fromNs: (ns) => {
    const rel = ns - epochSec * NS;
    if (fracDigits === 0) return divFloor(rel, unitNs).toString(); // integer-only format: whole units
    // sign and magnitude, so -0.25 prints as -0.25 rather than -1.75
    const neg = rel < 0n;
    const a = neg ? -rel : rel;
    const whole = a / unitNs, rem = a % unitNs;
    const digits = unitNs.toString().length - 1;
    const body = rem === 0n ? whole.toString() : whole.toString() + '.' + trimEndSet(rem.toString().padStart(digits, '0'), '0');
    return (neg && (whole !== 0n || rem !== 0n) ? '-' : '') + body;
  },
});
const daysFormat = (epochSec, julianOffsetDays = null) => ({
  toNs: (t) => {
    const v = scaledDecimal(t, 12); if (v === null) return null;
    const days = julianOffsetDays === null ? v : v - julianOffsetDays;
    let ns = days * DAY_NS / 10n ** 12n;
    // day fractions typed with limited decimals cannot resolve below a millisecond: round to ms
    ns = divFloor(ns + MS_NS / 2n, MS_NS) * MS_NS;
    return { ns: ns + epochSec * NS };
  },
  fromNs: (ns) => {
    // exact decimal arithmetic: days scaled by 10^12, rounded to the nearest unit
    let v = roundDiv((ns - epochSec * NS) * 10n ** 12n, DAY_NS);
    if (julianOffsetDays !== null) v += julianOffsetDays;
    return scaledToString(v, 12);
  },
});

const roundDiv = (a, b) => { const q = divFloor(a, b); return (a - q * b) * 2n >= b ? q + 1n : q; };
/** BigInt scaled by 10^scale -> decimal string, trailing zeros trimmed. */
function scaledToString(v, scale) {
  const neg = v < 0n; const a = neg ? -v : v;
  const str = a.toString().padStart(scale + 1, '0');
  const frac = trimEndSet(str.slice(-scale), '0');
  return (neg ? '-' : '') + str.slice(0, -scale) + (frac ? '.' + frac : '');
}
function oleToNs(t) {
  const n = Number(t);
  if (!Number.isFinite(n)) return null;
  // Negative OADates: integer part counts days back, fractional part is time of day forward
  const day = Math.trunc(n);
  const frac = Math.abs(n - day);
  const ms = BigInt(Math.round(frac * 86400000));
  return BigInt(day) * DAY_NS + ms * MS_NS + EPOCH.ole1899 * NS;
}
function oleScaled(ns) {
  const rel = ns - EPOCH.ole1899 * NS;
  const days = divFloor(rel, DAY_NS);
  const frac = roundDiv((rel - days * DAY_NS) * 10n ** 12n, DAY_NS);
  // negative OLE dates: the integer part is the day, the fraction is the (positive) time of day
  return days >= 0n ? days * 10n ** 12n + frac : days * 10n ** 12n - frac;
}
function nsToOle(ns) { return scaledToString(oleScaled(ns), 12); }

function dosToNs(v32, dateHigh = true) {
  const v = Number(BigInt.asUintN(32, v32));
  const date = dateHigh ? (v >>> 16) & 0xffff : v & 0xffff;
  const time = dateHigh ? v & 0xffff : (v >>> 16) & 0xffff;
  const day = date & 31, mon = (date >> 5) & 15, year = 1980 + (date >> 9);
  const sec = (time & 31) * 2, min = (time >> 5) & 63, hr = (time >> 11) & 31;
  if (day < 1 || mon < 1 || mon > 12 || hr > 23 || min > 59 || sec > 59) return null;
  const ms = Date.UTC(year, mon - 1, day, hr, min, sec);
  const chk = new Date(ms);
  if (chk.getUTCDate() !== day) return null;
  return BigInt(ms) * MS_NS;
}
function nsToDos(ns) {
  const d = new Date(Number(divFloor(ns, MS_NS)));
  const y = d.getUTCFullYear();
  if (y < 1980 || y > 2107) return null;
  const date = ((y - 1980) << 9) | ((d.getUTCMonth() + 1) << 5) | d.getUTCDate();
  const time = (d.getUTCHours() << 11) | (d.getUTCMinutes() << 5) | (d.getUTCSeconds() >> 1);
  return ((date << 16) | time) >>> 0;
}

const TICKS_MASK = (1n << 62n) - 1n;
const DOTNET_MAX_TICKS = 3155378975999999999n; // DateTime.MaxValue (9999-12-31T23:59:59.9999999)
// Restrict a seconds format to unsigned 32-bit values in both directions.
const u32 = (fmt) => ({
  toNs: (t) => { const p = parseNumber(t); if (!p || p.int < 0n || p.int > 0xffffffffn) return null; return fmt.toNs(t); },
  fromNs: (ns) => { const v = fmt.fromNs(ns); const m = /^(\d+)(\.\d+)?$/.exec(v); return m && BigInt(m[1]) <= 0xffffffffn ? v : null; },
});
const ntp64From = (epochSec) => (ns) => {
  const rel = ns - epochSec * NS;
  const sec = divFloor(rel, NS);
  if (sec < 0n || sec > 0xffffffffn) return null;
  const f = ((rel - sec * NS) << 32n) / NS;
  return '0x' + ((sec << 32n) | f).toString(16).padStart(16, '0');
};

export const FORMATS = [
  { id: 'unix_s', label: 'Unix seconds', tz: 'UTC', ...linear(NS, 0n, 9) },
  { id: 'unix_ms', label: 'Unix milliseconds (JavaScript, Java)', tz: 'UTC', ...linear(MS_NS, 0n, 6) },
  { id: 'unix_us', label: 'Unix microseconds / Mozilla PRTime', tz: 'UTC', ...linear(US_NS, 0n, 3) },
  { id: 'unix_ns', label: 'Unix nanoseconds / Apple APFS', tz: 'UTC', ...linear(1n, 0n, 0) },
  { id: 'filetime', label: 'Windows FILETIME / LDAP-AD (100 ns since 1601)', tz: 'UTC', ...linear(100n, EPOCH.win1601, 0) },
  { id: 'webkit', label: 'WebKit / Chrome (us since 1601)', tz: 'UTC', ...linear(US_NS, EPOCH.win1601, 3) },
  { id: 'cocoa', label: 'Cocoa / Mac absolute time (s since 2001)', tz: 'UTC', ...linear(NS, EPOCH.cocoa2001, 9) },
  { id: 'cocoa_ns', label: 'Mac absolute time (ns since 2001)', tz: 'UTC', ...linear(1n, EPOCH.cocoa2001, 0) },
  { id: 'hfs', label: 'HFS+ (s since 1904)', tz: 'UTC (volume create date is local time)', ...u32({ toNs: linear(NS, EPOCH.hfs1904, 9).toNs, fromNs: linear(NS, EPOCH.hfs1904, 0).fromNs }) },
  {
    id: 'ntp64', label: 'NTP 64-bit (32.32 fixed point, era 0 from 1900)', tz: 'UTC',
    toNs: (t) => { const p = parseNumber(t); if (!p || !p.isInt) return null; const v = BigInt.asUintN(64, p.int); return { ns: (v >> 32n) * NS + ((v & 0xffffffffn) * NS >> 32n) + EPOCH.ntp1900 * NS }; },
    fromNs: ntp64From(EPOCH.ntp1900),
  },
  {
    id: 'ntp64_era1', label: 'NTP 64-bit (era 1 from 2036-02-07)', tz: 'UTC',
    toNs: (t) => { const p = parseNumber(t); if (!p || !p.isInt) return null; const v = BigInt.asUintN(64, p.int); return { ns: (v >> 32n) * NS + ((v & 0xffffffffn) * NS >> 32n) + EPOCH.ntp2036 * NS }; },
    fromNs: ntp64From(EPOCH.ntp2036),
  },
  { id: 'ntp32', label: 'NTP 32-bit seconds (era 0 from 1900)', tz: 'UTC', ...u32({ toNs: linear(NS, EPOCH.ntp1900, 9).toNs, fromNs: linear(NS, EPOCH.ntp1900, 0).fromNs }) },
  { id: 'ntp32_era1', label: 'NTP 32-bit seconds (era 1 from 2036)', tz: 'UTC', ...u32({ toNs: linear(NS, EPOCH.ntp2036, 9).toNs, fromNs: linear(NS, EPOCH.ntp2036, 0).fromNs }) },
  {
    id: 'dos', label: 'FAT / DOS date-time (date high word, time low word)', tz: 'local wall-clock, shown as UTC',
    toNs: (t) => { const p = parseNumber(t); if (!p || !p.isInt) return null; const ns = dosToNs(p.int, true); return ns === null ? null : { ns }; },
    fromNs: (ns) => { const v = nsToDos(ns); return v === null ? null : '0x' + v.toString(16).padStart(8, '0'); },
  },
  {
    id: 'dos_swapped', label: 'FAT / DOS date-time (time high word, date low word)', tz: 'local wall-clock, shown as UTC',
    toNs: (t) => { const p = parseNumber(t); if (!p || !p.isInt) return null; const ns = dosToNs(p.int, false); return ns === null ? null : { ns }; },
    fromNs: (ns) => { const v = nsToDos(ns); return v === null ? null : '0x' + (((v & 0xffff) << 16 | (v >>> 16)) >>> 0).toString(16).padStart(8, '0'); },
  },
  {
    id: 'exfat', label: 'exFAT timestamp (DOS layout + 10 ms + UTC offset byte)', tz: 'UTC when the offset byte is valid, else local',
    toNs: (t) => {
      // 0xTTTTTTTT[MM[OO]] : 32-bit DOS value, optional 10 ms increment byte, optional UTC offset byte
      const h = String(t).trim().replace(/^0x/i, '');
      if (!/^[0-9a-f]{8}([0-9a-f]{2}){0,2}$/i.test(h)) { const p = parseNumber(t); if (!p || !p.isInt) return null; const ns = dosToNs(p.int, true); return ns === null ? null : { ns }; }
      let ns = dosToNs(BigInt('0x' + h.slice(0, 8)), true);
      if (ns === null) return null;
      let note = 'no UTC offset byte; local time';
      if (h.length >= 10) { const inc = parseInt(h.slice(8, 10), 16); if (inc > 199) return null; ns += BigInt(inc) * 10n * MS_NS; }
      if (h.length >= 12) {
        const o = parseInt(h.slice(10, 12), 16);
        if (o & 0x80) { let q = o & 0x7f; if (q & 0x40) q -= 0x80; ns -= BigInt(q * 15 * 60) * NS; note = `UTC offset ${q >= 0 ? '+' : '-'}${String(Math.floor(Math.abs(q) * 15 / 60)).padStart(2, '0')}:${String(Math.abs(q) * 15 % 60).padStart(2, '0')} applied`; } else note = 'offset byte not valid; local time';
      }
      return { ns, note };
    },
    fromNs: (ns) => { const v = nsToDos(ns); if (v === null) return null; const inc = Number(modPos(ns, 2n * NS) / (10n * MS_NS)); return '0x' + v.toString(16).padStart(8, '0') + inc.toString(16).padStart(2, '0') + '80'; },
  },
  {
    id: 'dotnet_ticks', label: '.NET DateTime ticks (100 ns since 0001-01-01)', tz: 'UTC (kind unknown)',
    toNs: (t) => { const p = parseNumber(t); if (!p || !p.isInt || p.int < 0n || p.int > DOTNET_MAX_TICKS) return null; return { ns: p.int * 100n + EPOCH.ad0001 * NS }; },
    fromNs: (ns) => { const v = divFloor(ns - EPOCH.ad0001 * NS, 100n); return v < 0n || v > DOTNET_MAX_TICKS ? null : v.toString(); },
  },
  {
    id: 'dotnet_binary', label: '.NET DateTime.ToBinary / dateData (kind in top 2 bits)', tz: 'per kind bits',
    toNs: (t) => {
      const p = parseNumber(t); if (!p || !p.isInt) return null;
      const v = BigInt.asUintN(64, p.int);
      const kind = Number(v >> 62n);
      const ticks = v & TICKS_MASK;
      if (ticks > DOTNET_MAX_TICKS) return null;
      const kinds = ['Unspecified', 'Utc', 'Local', 'Local (ambiguous DST)'];
      const note = `kind ${kinds[kind]}` + (kind >= 2 ? '; ToBinary stores Local as UTC ticks (internal dateData would hold local ticks)' : '');
      return { ns: ticks * 100n + EPOCH.ad0001 * NS, note };
    },
    fromNs: (ns) => { const v = divFloor(ns - EPOCH.ad0001 * NS, 100n); return v < 0n || v > DOTNET_MAX_TICKS ? null : (v | (1n << 62n)).toString(); },
  },
  {
    id: 'oadate', label: 'OLE Automation date (days since 1899-12-30)', tz: 'no zone stored, shown as UTC',
    toNs: (t) => { const ns = oleToNs(t); return ns === null ? null : { ns }; },
    fromNs: nsToOle,
  },
  {
    id: 'excel1900', label: 'Excel serial (1900 system, with the 1900 leap-year bug)', tz: 'no zone stored, shown as UTC',
    toNs: (t) => {
      const n = Number(t); if (!Number.isFinite(n) || n < 0) return null;
      if (n >= 60 && n < 61) return { ns: oleToNs(n), note: 'serial 60 is the non-existent 1900-02-29; shown as 1900-02-28/03-01 boundary' };
      return { ns: oleToNs(n < 60 ? n + 1 : n) };
    },
    fromNs: (ns) => { const v = oleScaled(ns); return scaledToString(v < 61n * 10n ** 12n ? v - 10n ** 12n : v, 12); },
  },
  { id: 'excel1904', label: 'Excel serial (1904 system)', tz: 'no zone stored, shown as UTC', ...daysFormat(EPOCH.excel1904) },
  {
    id: 'gps', label: 'GPS time (s since 1980-01-06, no leap seconds)', tz: 'UTC after removing GPS-UTC leap seconds',
    toNs: (t) => {
      const wk = String(t).trim().match(/^(\d+)\s*[,:/ ]\s*(\d+(?:\.\d+)?)$/);
      let v;
      if (wk) v = scaledDecimal(String(BigInt(wk[1]) * 604800n), 9) + scaledDecimal(wk[2], 9);
      else v = scaledDecimal(t, 9);
      if (v === null) return null;
      const gpsUnix = v + EPOCH.gps1980 * NS;
      const gsec = Number(divFloor(gpsUnix, NS));
      const leap = gpsLeapAtGps(gsec);
      let note = `GPS-UTC offset ${leap} s` + (wk ? `; week ${wk[1]}, ${wk[2]} s of week` : '');
      // the GPS second just before a new offset takes effect is the inserted UTC second 23:59:60
      for (const [t0, v] of GPS_LEAPS) if (gsec === t0 + v - 1) note += `; this GPS second is the leap second ${isoFromNs(BigInt(t0 - 1) * NS).replace(/:59Z$/, ':60Z')}, shown as the following second`;
      return { ns: gpsUnix - BigInt(leap) * NS, note };
    },
    fromNs: (ns) => { const leap = gpsLeapAtUtc(Number(divFloor(ns, NS))); return linear(NS, EPOCH.gps1980, 9).fromNs(ns + BigInt(leap) * NS); },
  },
  { id: 'julian', label: 'Julian Date / SQLite julianday()', tz: 'UTC', ...daysFormat(0n, 2440587500000000000n) },
  { id: 'mjd', label: 'Modified Julian Date', tz: 'UTC', ...daysFormat(0n, 40587000000000000n) },
  {
    id: 'totp30', label: 'TOTP time step (30 s)', tz: 'UTC (start of the step)',
    toNs: (t) => { const p = parseNumber(t); if (!p || !p.isInt) return null; return { ns: p.int * 30n * NS, note: 'window ' + isoFromNs(p.int * 30n * NS) + ' to ' + isoFromNs((p.int + 1n) * 30n * NS) }; },
    fromNs: (ns) => divFloor(ns, 30n * NS).toString(),
  },
];
const FMT = new Map(FORMATS.map((f) => [f.id, f]));

// ---------------------------------------------------------------------------
// ID / structured formats (decode only, plus minimal ID for a given time)
// ---------------------------------------------------------------------------
const SNOWFLAKES = [
  { id: 'snowflake_twitter', label: 'Twitter / X snowflake', epochMs: 1288834974657n, shift: 22n, fields: (v) => `datacenter ${(v >> 17n) & 31n}, worker ${(v >> 12n) & 31n}, sequence ${v & 4095n}` },
  { id: 'snowflake_discord', label: 'Discord snowflake', epochMs: 1420070400000n, shift: 22n, fields: (v) => `worker ${(v >> 17n) & 31n}, process ${(v >> 12n) & 31n}, increment ${v & 4095n}` },
  { id: 'snowflake_instagram', label: 'Instagram id', epochMs: 1314220021721n, shift: 23n, fields: (v) => `shard ${(v >> 10n) & 8191n}, sequence ${v & 1023n}` },
];
const CROCKFORD = '0123456789ABCDEFGHJKMNPQRSTVWXYZ';
const B62 = '0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz';
const FIREBASE = '-0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ_abcdefghijklmnopqrstuvwxyz';

function decodeUlid(s) {
  if (!/^[0-7][0-9A-HJKMNP-TV-Z]{25}$/i.test(s)) return null;
  let ms = 0n;
  for (const c of s.slice(0, 10).toUpperCase()) ms = ms * 32n + BigInt(CROCKFORD.indexOf(c));
  return { ns: ms * MS_NS, note: 'randomness ' + s.slice(10).toUpperCase() };
}
function decodeUuid(s) {
  const h = s.replace(/[{}-]/g, '').toLowerCase();
  if (!/^[0-9a-f]{32}$/.test(h)) return null;
  const ver = parseInt(h[12], 16);
  const variant = parseInt(h[16], 16);
  if ((variant & 0xc) !== 0x8) return { note: `not an RFC 4122/9562 variant UUID (variant nibble ${h[16]})` };
  if (ver === 1 || ver === 6) {
    let t;
    if (ver === 1) t = (BigInt('0x' + h.slice(13, 16)) << 48n) | (BigInt('0x' + h.slice(8, 12)) << 32n) | BigInt('0x' + h.slice(0, 8));
    else t = (BigInt('0x' + h.slice(0, 12)) << 12n) | BigInt('0x' + h.slice(13, 16));
    const clock = parseInt(h.slice(16, 20), 16) & 0x3fff;
    const node = h.slice(20).match(/../g).join(':');
    const multicast = (parseInt(h.slice(20, 22), 16) & 1) === 1;
    return { ns: t * 100n + EPOCH.greg1582 * NS, version: ver, note: `clock sequence ${clock}, node ${node} (${multicast ? 'random node id, multicast bit set' : 'MAC address'})` };
  }
  if (ver === 7) {
    const ms = BigInt('0x' + h.slice(0, 12));
    return { ns: ms * MS_NS, version: 7, note: 'random bits ' + h.slice(13, 16) + '-' + h.slice(16) };
  }
  return { version: ver, note: `UUID version ${ver} carries no timestamp` };
}
function decodeObjectId(s) {
  if (!/^[0-9a-f]{24}$/i.test(s)) return null;
  const sec = BigInt('0x' + s.slice(0, 8));
  return { ns: sec * NS, note: `random ${s.slice(8, 18)}, counter ${parseInt(s.slice(18), 16)}` };
}
function decodeKsuid(s) {
  if (!/^[0-9A-Za-z]{27}$/.test(s)) return null;
  let v = 0n;
  for (const c of s) v = v * 62n + BigInt(B62.indexOf(c));
  if (v >> 160n) return null;
  const sec = v >> 128n;
  return { ns: (sec + EPOCH.ksuid) * NS, note: 'payload ' + (v & ((1n << 128n) - 1n)).toString(16).padStart(32, '0') };
}
function decodeFirebase(s) {
  if (!/^[-0-9A-Za-z_]{20}$/.test(s)) return null;
  let ms = 0n;
  for (const c of s.slice(0, 8)) ms = ms * 64n + BigInt(FIREBASE.indexOf(c));
  return { ns: ms * MS_NS, note: 'random ' + s.slice(8) };
}
function decodeSystemtime(bytes) {
  if (bytes.length !== 16) return null;
  const u = (i) => bytes[i] | (bytes[i + 1] << 8);
  const [y, mo, dow, d, h, mi, se, ms] = [0, 2, 4, 6, 8, 10, 12, 14].map(u);
  if (y < 1601 || y > 30827 || mo < 1 || mo > 12 || d < 1 || d > 31 || dow > 6 || h > 23 || mi > 59 || se > 59 || ms > 999) return null;
  const t = Date.UTC(y, mo - 1, d, h, mi, se, ms);
  const chk = new Date(t);
  if (chk.getUTCDate() !== d) return null;
  const note = chk.getUTCDay() === dow ? 'day-of-week field consistent' : `day-of-week field ${dow} does not match (${chk.getUTCDay()})`;
  return { ns: BigInt(t) * MS_NS, note, dowOk: chk.getUTCDay() === dow };
}

// ---------------------------------------------------------------------------
// identification
// ---------------------------------------------------------------------------
const NOW_YEAR = new Date().getUTCFullYear();
function reasonableness(ns) {
  const y = yearOf(ns);
  if (y === null) return 0;
  if (y >= 2000 && y <= NOW_YEAR + 5) return 1;
  if ((y >= 1985 && y < 2000) || (y > NOW_YEAR + 5 && y <= 2040)) return 0.75;
  if ((y >= 1970 && y < 1985) || (y > 2040 && y <= 2100)) return 0.45;
  if (y >= 1601 && y <= 2500) return 0.15;
  return 0.02;
}
const PRIORITY = ['unix_s', 'unix_ms', 'filetime', 'webkit', 'unix_us', 'unix_ns', 'cocoa', 'dotnet_ticks', 'hfs', 'ntp64', 'dos', 'oadate', 'excel1900', 'julian', 'gps', 'mjd', 'cocoa_ns', 'ntp32', 'excel1904', 'dotnet_binary', 'exfat', 'dos_swapped', 'ntp64_era1', 'ntp32_era1', 'totp30'];

/**
 * Identify plausible timestamp interpretations.
 * @returns {{ input: string, candidates: Array<{ format, label, iso, score, tz, note, source }>, warnings: string[] }}
 */
export function identifyTimestamp(input) {
  const raw = String(input == null ? '' : input).trim();
  const out = [];
  const warnings = [];
  const seen = new Set();
  const add = (format, label, ns, tz, note, source, bonus = 0, epochNs = null) => {
    if (ns === null || ns === undefined) return;
    const iso = isoFromNs(ns);
    if (!iso) return;
    const key = format + '|' + iso;
    if (seen.has(key)) return;
    seen.add(key);
    let r = reasonableness(ns) + bonus;
    // a value within a few weeks of the format's own epoch is almost always a small counter, not a date
    if (epochNs !== null && (ns - epochNs < 0n ? epochNs - ns : ns - epochNs) < 30n * DAY_NS) { r -= 0.6; note = (note ? note + '; ' : '') + 'within 30 days of this format\'s epoch'; }
    const score = Math.round(r * 100) / 100;
    out.push({ format, label, iso, score, tz, note: note || '', source });
  };
  if (!raw) return { input: raw, candidates: [], warnings: ['empty input'] };

  // structured identifiers first
  const ulid = decodeUlid(raw); if (ulid) add('ulid', 'ULID', ulid.ns, 'UTC', ulid.note, 'ULID text', 0.5);
  const uuid = /^\{?[0-9a-f]{8}-?[0-9a-f]{4}-?[0-9a-f]{4}-?[0-9a-f]{4}-?[0-9a-f]{12}\}?$/i.test(raw) ? decodeUuid(raw) : null;
  if (uuid) { if (uuid.ns !== undefined) add('uuid_v' + uuid.version, `UUIDv${uuid.version}`, uuid.ns, 'UTC', uuid.note, 'UUID', 0.6); else warnings.push(uuid.note); }
  const oid = decodeObjectId(raw); if (oid) add('objectid', 'MongoDB ObjectId', oid.ns, 'UTC', oid.note, '24 hex digits', 0.3);
  const ks = decodeKsuid(raw); if (ks && /[A-Za-z]/.test(raw)) add('ksuid', 'KSUID', ks.ns, 'UTC', ks.note, '27 base62 characters', 0.3);
  const fb = decodeFirebase(raw); if (fb && /^-/.test(raw)) add('firebase', 'Firebase push id', fb.ns, 'UTC', fb.note, '20 characters', 0.3);
  else if (fb) add('firebase', 'Firebase push id', fb.ns, 'UTC', fb.note, '20 characters', 0);

  // numbers
  const num = parseNumber(raw);
  const consider = [];
  if (num) consider.push({ text: num.isInt ? num.int.toString() : num.text, src: /^0x/i.test(raw) ? 'hex number' : 'decimal', isInt: num.isInt });
  // hex / byte strings: read as big- and little-endian integers
  const hexClean = raw.replace(/^0x/i, '').replace(/[\s:-]/g, '');
  if (/^[0-9a-f]+$/i.test(hexClean) && hexClean.length % 2 === 0 && hexClean.length >= 8 && hexClean.length <= 32 && (!num || /[a-f]/i.test(raw) || /^0x/i.test(raw) || hexClean.length >= 8)) {
    const bytes = Uint8Array.from(hexClean.match(/../g).map((x) => parseInt(x, 16)));
    const be = BigInt('0x' + hexClean);
    const le = BigInt('0x' + [...bytes].reverse().map((b) => b.toString(16).padStart(2, '0')).join(''));
    if (bytes.length === 4 || bytes.length === 8) {
      if (!num || /[a-f]/i.test(raw) || /^0x/i.test(raw)) consider.push({ text: be.toString(), src: `${bytes.length}-byte big-endian`, isInt: true });
      consider.push({ text: le.toString(), src: `${bytes.length}-byte little-endian`, isInt: true });
      if (bytes.length === 8) {
        // IEEE 754 double (OLE date / Cocoa seconds are often stored as doubles)
        for (const [lab, littleEndian] of [['big-endian', false], ['little-endian', true]]) {
          const dv = new DataView(bytes.buffer); const d = dv.getFloat64(0, littleEndian);
          if (Number.isFinite(d) && Math.abs(d) > 1 && Math.abs(d) < 1e12) consider.push({ text: String(d), src: `8-byte double ${lab}`, isInt: false, double: true });
        }
      }
    }
    if (bytes.length === 6 || bytes.length === 5) {
      const ex = FMT.get('exfat').toNs(hexClean);
      if (ex) add('exfat', 'exFAT timestamp', ex.ns, 'see note', ex.note, `${bytes.length} bytes`);
    }
    if (bytes.length === 16) {
      const st = decodeSystemtime(bytes);
      if (st) add('systemtime', 'Windows SYSTEMTIME (16 bytes)', st.ns, 'UTC or local (struct has no zone)', st.note, '16 bytes little-endian', st.dowOk ? 0.4 : 0);
    }
  }
  for (const c of consider) {
    const isInt = c.isInt;
    const v = isInt ? BigInt(c.text) : null;
    for (const id of PRIORITY) {
      const f = FMT.get(id);
      if (!isInt && !['unix_s', 'unix_ms', 'cocoa', 'oadate', 'excel1900', 'excel1904', 'julian', 'mjd', 'gps', 'hfs'].includes(id)) continue;
      if (isInt && v < 0n && !['unix_s', 'unix_ms', 'unix_us', 'unix_ns', 'cocoa'].includes(id)) continue;
      if (isInt && ['dos', 'dos_swapped', 'ntp32', 'ntp32_era1', 'hfs'].includes(id) && v > 0xffffffffn) continue;
      if (['oadate', 'excel1900', 'excel1904', 'julian', 'mjd'].includes(id) && Math.abs(Number(c.text)) > 3e6) continue;
      if (id === 'totp30' && (v === null || v > 1n << 40n)) continue;
      let r;
      try { r = f.toNs(c.text); } catch { r = null; }
      if (!r) continue;
      let epochNs = null;
      try { const z = f.toNs('0'); epochNs = z ? z.ns : null; } catch { epochNs = null; }
      if (['dos', 'dos_swapped', 'exfat', 'excel1900', 'gps', 'dotnet_binary', 'totp30'].includes(id)) epochNs = null;
      add(id, f.label, r.ns, f.tz, r.note, c.src, c.double ? -0.05 : 0, epochNs);
    }
    if (isInt && v > 0n) {
      for (const sf of SNOWFLAKES) {
        if (v < 1n << (sf.shift + 20n)) continue;
        const ms = (v >> sf.shift) + sf.epochMs;
        add(sf.id, sf.label, ms * MS_NS, 'UTC', sf.fields(v), c.src, -0.02);
      }
    }
  }
  out.sort((a, b) => b.score - a.score || PRIORITY.indexOf(a.format) - PRIORITY.indexOf(b.format));
  return { input: raw, candidates: out, warnings };
}

// ---------------------------------------------------------------------------
// conversion
// ---------------------------------------------------------------------------
// UTC dates whose last minute had a 61st second (23:59:60)
const LEAP_SECOND_DATES = new Set(['1972-06-30', '1972-12-31', '1973-12-31', '1974-12-31', '1975-12-31', '1976-12-31', '1977-12-31', '1978-12-31', '1979-12-31',
  '1981-06-30', '1982-06-30', '1983-06-30', '1985-06-30', '1987-12-31', '1989-12-31', '1990-12-31', '1992-06-30', '1993-06-30', '1994-06-30', '1995-12-31',
  '1997-06-30', '1998-12-31', '2005-12-31', '2008-12-31', '2012-06-30', '2015-06-30', '2016-12-31']);
const MONTHS = { jan: 1, feb: 2, mar: 3, apr: 4, may: 5, jun: 6, jul: 7, aug: 8, sep: 9, sept: 9, oct: 10, nov: 11, dec: 12,
  january: 1, february: 2, march: 3, april: 4, june: 6, july: 7, august: 8, september: 9, october: 10, november: 11, december: 12 };
const pad2 = (n) => String(n).padStart(2, '0');
const isLeap = (y) => (y % 4 === 0 && y % 100 !== 0) || y % 400 === 0;
const daysIn = (y, m) => [31, isLeap(y) ? 29 : 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31][m - 1];
// Date.UTC maps years 0-99 to 1900-1999; set the full year explicitly
const utcFromParts = (Y, M, D, h = 0, mi = 0, sc = 0) => { const d = new Date(Date.UTC(2000, M - 1, D, h, mi, sc)); d.setUTCFullYear(Y); return d.getTime(); };

/**
 * Offset in minutes of a zone at a given UTC instant. Zone: 'UTC', '+02:00', '-0530', 'UTC+2', or an IANA name.
 * Returns { minutes } or { error }.
 */
export function zoneOffsetAt(zone, utcMs) {
  const z = String(zone || 'UTC').trim();
  if (/^(utc|gmt|z)$/i.test(z)) return { minutes: 0 };
  const m = z.match(/^(?:utc|gmt)?\s*([+-])(\d{1,2})(?::?(\d{2}))?$/i);
  if (m) { const v = Number(m[2]) * 60 + Number(m[3] || 0); if (Number(m[2]) > 14 || Number(m[3] || 0) > 59) return { error: `offset ${z} out of range` }; return { minutes: m[1] === '-' ? -v : v }; }
  let fmt;
  try { fmt = new Intl.DateTimeFormat('en-US', { timeZone: z, hourCycle: 'h23', year: 'numeric', month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit', second: '2-digit' }); }
  catch { return { error: `unknown time zone "${z}" (use an IANA name such as Europe/Warsaw or an offset such as +02:00)` }; }
  const parts = Object.fromEntries(fmt.formatToParts(new Date(utcMs)).map((p) => [p.type, p.value]));
  const asUtc = Date.UTC(Number(parts.year), Number(parts.month) - 1, Number(parts.day), Number(parts.hour), Number(parts.minute), Number(parts.second));
  return { minutes: Math.round((asUtc - Math.floor(utcMs / 1000) * 1000) / 60000) };
}
/** Convert a wall-clock time in a zone to UTC ms. Returns { ms, minutes } or { error }. */
function wallToUtc(wallMs, zone) {
  const o1 = zoneOffsetAt(zone, wallMs); if (o1.error) return o1;
  let utc = wallMs - o1.minutes * 60000;
  const o2 = zoneOffsetAt(zone, utc); if (o2.error) return o2;
  utc = wallMs - o2.minutes * 60000;
  return { ms: utc, minutes: o2.minutes };
}
const fmtOffset = (min) => (min < 0 ? '-' : '+') + pad2(Math.floor(Math.abs(min) / 60)) + ':' + pad2(Math.abs(min) % 60);

/**
 * Parse a date string. Non-ISO strings are read in the source zone (default UTC), never in the
 * machine's local zone. Numeric day/month orders that are ambiguous are rejected in 'auto' mode.
 * @returns {{ ns: bigint, assumptions: string[], notes: string[] } | { error: string }}
 */
export function parseDateInput(text, zone = 'UTC', order = 'auto') {
  const t = String(text).trim();
  const assumptions = [], notes = [];
  if (/^now$/i.test(t)) return { ns: BigInt(Date.now()) * MS_NS, assumptions: ['current system clock'], notes };
  let Y, M, D, h = 0, mi = 0, sec = 0, frac = '', zoneTok = null;
  let m;
  const timeRe = /(\d{1,2}):(\d{2})(?::(\d{2})(?:[.,](\d{1,9}))?)?\s*(am|pm)?/i;
  const zoneRe = /(?:\s|^|(?<=\d))(Z|UTC|GMT|(?:UTC|GMT)?[+-]\d{1,2}(?::?\d{2})?)$/i;
  let rest = t;
  const zm = rest.match(zoneRe);
  if (zm && !/^\d{4}-\d{2}-\d{2}$/.test(rest)) { zoneTok = zm[1]; rest = rest.slice(0, zm.index).trim(); }
  if ((m = rest.match(/^(\d{4})[-/.](\d{1,2})[-/.](\d{1,2})(?:[T\s]+(.*))?$/i))) {
    Y = +m[1]; M = +m[2]; D = +m[3]; rest = m[4] || '';
  } else if ((m = rest.match(/^(\d{1,2})[-/.](\d{1,2})[-/.](\d{2}|\d{4})(?:[T\s,]+(.*))?$/))) {
    const a = +m[1], b = +m[2];
    Y = +m[3];
    if (m[3].length === 2) { Y += Y < 69 ? 2000 : 1900; assumptions.push(`two-digit year ${m[3]} read as ${Y}`); }
    const canDMY = b >= 1 && b <= 12 && a >= 1 && a <= 31, canMDY = a >= 1 && a <= 12 && b >= 1 && b <= 31;
    let ord = order;
    if (ord === 'auto') {
      if (canDMY && canMDY && a !== b) return { error: `ambiguous date "${m[1]}/${m[2]}/${m[3]}": day-month-year gives ${Y}-${pad2(b)}-${pad2(a)}, month-day-year gives ${Y}-${pad2(a)}-${pad2(b)}. Set the date order parameter.` };
      ord = canDMY ? 'dmy' : 'mdy';
      assumptions.push(`date order ${ord === 'dmy' ? 'day-month-year' : 'month-day-year'} (the only valid reading)`);
    } else assumptions.push(`date order ${ord === 'dmy' ? 'day-month-year' : 'month-day-year'} (parameter)`);
    if (ord === 'dmy') { D = a; M = b; } else { M = a; D = b; }
    rest = m[4] || '';
  } else {
    // month-name forms: "Jan 2 2024 10:00", "2 Jan 2024", "Tue, 02 Jan 2024 10:00:00", "January 2, 2024"
    const s2 = rest.replace(/^(mon|tue|wed|thu|fri|sat|sun)[a-z]*,?\s*/i, '');
    const tm = s2.match(timeRe);
    const datePart = tm ? (s2.slice(0, tm.index) + ' ' + s2.slice(tm.index + tm[0].length)).trim() : s2;
    const toks = datePart.split(/[\s,]+/).filter(Boolean);
    const mon = toks.find((x) => MONTHS[x.toLowerCase().replace(/\.$/, '')]);
    const nums = toks.filter((x) => /^\d+$/.test(x));
    if (!mon || nums.length !== 2 || toks.length !== 3) return { error: `unrecognised date "${t}". Expected ISO 8601 (2024-01-02T10:00:00Z), dd/mm/yyyy, "2 Jan 2024 10:00", RFC 2822 or "now".` };
    M = MONTHS[mon.toLowerCase().replace(/\.$/, '')];
    const [n1, n2] = nums;
    if (n1.length === 4) { Y = +n1; D = +n2; } else if (n2.length === 4) { Y = +n2; D = +n1; } else return { error: `year must have four digits in "${t}"` };
    rest = tm ? tm[0] : '';
  }
  rest = rest.trim();
  if (rest) {
    const tm = rest.match(new RegExp('^' + timeRe.source + '$', 'i'));
    if (!tm) return { error: `cannot read the time "${rest}"` };
    h = +tm[1]; mi = +tm[2]; sec = +(tm[3] || 0); frac = tm[4] || '';
    if (tm[5]) { if (h < 1 || h > 12) return { error: `hour ${h} is not valid with ${tm[5]}` }; h = (h % 12) + (/pm/i.test(tm[5]) ? 12 : 0); }
  }
  if (M < 1 || M > 12) return { error: `month ${M} is not valid` };
  if (D < 1 || D > daysIn(Y, M)) return { error: `${Y}-${pad2(M)} has ${daysIn(Y, M)} days; day ${D} is not valid` };
  if (h > 23 || mi > 59 || sec > 60) return { error: `time ${pad2(h)}:${pad2(mi)}:${pad2(sec)} is not valid` };
  let leap = false;
  if (sec === 60) {
    const key = `${Y}-${pad2(M)}-${pad2(D)}`;
    if (!(h === 23 && mi === 59 && LEAP_SECOND_DATES.has(key))) return { error: `${key} ${pad2(h)}:${pad2(mi)}:60 is not a leap second (leap seconds occur only at 23:59:60 UTC on the IERS dates)` };
    leap = true; sec = 59;
  }
  const wall = utcFromParts(Y, M, D, h, mi, sec);
  let utcMs, zoneDesc;
  if (zoneTok) {
    const o = zoneOffsetAt(/^z$/i.test(zoneTok) ? 'UTC' : zoneTok, wall);
    if (o.error) return { error: o.error };
    utcMs = wall - o.minutes * 60000; zoneDesc = `zone ${zoneTok} given in the input (${fmtOffset(o.minutes)})`;
  } else {
    const r = wallToUtc(wall, zone);
    if (r.error) return { error: r.error };
    utcMs = r.ms; zoneDesc = `no zone in the input; read as ${zone || 'UTC'} (${fmtOffset(r.minutes)}, source time zone parameter)`;
  }
  assumptions.unshift(zoneDesc);
  let ns = BigInt(utcMs) * MS_NS + BigInt((frac || '').padEnd(9, '0'));
  if (leap) { ns += NS; notes.push('leap second 23:59:60 UTC: the same instant as the following 00:00:00 in every count that ignores leap seconds'); }
  return { ns, assumptions, notes };
}
/** Back-compatible wrapper: date string -> ns (UTC for strings without a zone) or null. */
export function parseDateToNs(text) { const r = parseDateInput(text); return r.error ? null : r.ns; }

const WALL_CLOCK = new Set(['dos', 'dos_swapped', 'oadate', 'excel1900', 'excel1904', 'systemtime']);

const ID_TARGETS = ['ulid', 'uuid_v7', 'uuid_v1', 'objectid', 'snowflake_twitter', 'snowflake_discord', 'snowflake_instagram', 'ksuid', 'firebase'];
function minimalId(target, ns) {
  const ms = divFloor(ns, MS_NS);
  switch (target) {
    case 'ulid': { let v = ms, s = ''; for (let i = 0; i < 10; i++) { s = CROCKFORD[Number(v & 31n)] + s; v >>= 5n; } return s + '0'.repeat(16); }
    case 'uuid_v7': { const h = ms.toString(16).padStart(12, '0'); return `${h.slice(0, 8)}-${h.slice(8, 12)}-7000-8000-000000000000`; }
    case 'uuid_v1': { const t = (ns - EPOCH.greg1582 * NS) / 100n; const h = t.toString(16).padStart(15, '0'); return `${h.slice(7, 15)}-${h.slice(3, 7)}-1${h.slice(0, 3)}-8000-000000000000`; }
    case 'objectid': return divFloor(ns, NS).toString(16).padStart(8, '0') + '0'.repeat(16);
    case 'ksuid': { let v = (divFloor(ns, NS) - EPOCH.ksuid) << 128n, s = ''; for (let i = 0; i < 27; i++) { s = B62[Number(v % 62n)] + s; v /= 62n; } return s; }
    case 'firebase': { let v = ms, s = ''; for (let i = 0; i < 8; i++) { s = FIREBASE[Number(v & 63n)] + s; v >>= 6n; } return s + '-'.repeat(12); }
    default: { const sf = SNOWFLAKES.find((x) => x.id === target); return ((ms - sf.epochMs) << sf.shift).toString(); }
  }
}
function decodeIdToNs(source, text) {
  const t = String(text).trim();
  switch (source) {
    case 'ulid': return decodeUlid(t);
    case 'uuid_v1': case 'uuid_v6': case 'uuid_v7': case 'uuid': { const r = decodeUuid(t); return r && r.ns !== undefined ? r : null; }
    case 'objectid': return decodeObjectId(t);
    case 'ksuid': return decodeKsuid(t);
    case 'firebase': return decodeFirebase(t);
    case 'systemtime': { const b = toBytes(t); return decodeSystemtime(b); }
    default: {
      const sf = SNOWFLAKES.find((x) => x.id === source);
      if (sf) { const p = parseNumber(t); if (!p || !p.isInt) return null; return { ns: ((p.int >> sf.shift) + sf.epochMs) * MS_NS, note: sf.fields(p.int) }; }
      return null;
    }
  }
}

export function timestampConvertOp(input, from = 'iso', to = 'all', zone = 'UTC', order = 'auto') {
  const t = String(input == null ? '' : input).trim();
  if (!t) return 'Error: no input. Expected a number, an ID or a date string.';
  if (to !== 'all' && to !== 'iso' && !FMT.has(to) && !ID_TARGETS.includes(to)) return `Error: unknown target format "${to}".`;
  let r = null;
  const assumptions = [];
  if (from === 'iso') {
    const p = parseDateInput(t, zone || 'UTC', order || 'auto');
    if (p.error) return 'Error: ' + p.error;
    r = { ns: p.ns, note: p.notes.join('; ') };
    assumptions.push(...p.assumptions);
  } else {
    if (FMT.has(from)) { try { r = FMT.get(from).toNs(t); } catch { r = null; } }
    else r = decodeIdToNs(from, t);
    if (!r || r.ns === undefined) return `Error: "${t}" is not a valid value for ${(FMT.get(from) || { label: from }).label}.`;
    const exfatLocal = from === 'exfat' && !/UTC offset .* applied/.test(r.note || '');
    if (WALL_CLOCK.has(from) || exfatLocal) {
      // wall-clock formats store no zone: interpret in the source zone
      const wall = Number(divFloor(r.ns, MS_NS));
      const sub = modPos(r.ns, MS_NS);
      const w = wallToUtc(wall, zone || 'UTC');
      if (w.error) return 'Error: ' + w.error;
      r = { ...r, ns: BigInt(w.ms) * MS_NS + sub };
      assumptions.push(`wall-clock value with no zone; read as ${zone || 'UTC'} (${fmtOffset(w.minutes)}, source time zone parameter)`);
    } else assumptions.push('value is UTC by definition of the format');
  }
  const iso = isoFromNs(r.ns);
  if (!iso) return 'Error: the instant is outside the representable date range (+-275760 years).';
  const assumed = `Assumed: ${assumptions.join('; ')}`;
  if (to !== 'all') {
    let v;
    if (to === 'iso') v = iso;
    else if (FMT.has(to)) { try { v = FMT.get(to).fromNs(r.ns); } catch { v = null; } }
    else { try { v = minimalId(to, r.ns); } catch { v = null; } }
    if (v === null) return `Error: ${iso} cannot be represented as ${(FMT.get(to) || { label: to }).label} (out of range).`;
    return [v, assumed, r.note ? 'Note: ' + r.note : ''].filter(Boolean).join('\n');
  }
  const L = ['Timestamp Convert', '='.repeat(60), `Input:     ${t} (${from === 'iso' ? 'date string' : (FMT.get(from) || { label: from }).label})`, `UTC:       ${iso}`];
  L.push(assumed);
  if (r.note) L.push(`Note:      ${r.note}`);
  L.push('Output:    all values are UTC instants; wall-clock formats show the UTC wall time');
  L.push('');
  for (const id of [...FORMATS.map((f) => f.id), ...ID_TARGETS]) {
    if (FMT.has(id)) {
      const f = FMT.get(id);
      let v;
      try { v = f.fromNs(r.ns); } catch { v = null; }
      L.push(`${f.label.padEnd(58)} ${v === null ? '(out of range)' : v}`);
    } else {
      let v;
      try { v = minimalId(id, r.ns); } catch { v = null; }
      L.push(`${(id + ' (smallest id at this time)').padEnd(58)} ${v === null ? '(out of range)' : v}`);
    }
  }
  return L.join('\n');
}

export function timestampIdentifyOp(input) {
  const len = String(input == null ? '' : input).trim().length;
  if (len > 256) return `Error: input is ${len} characters; expected a single number, hex/byte string (up to 16 bytes) or ID.`;
  const r = identifyTimestamp(input);
  if (!r.input) return 'Error: no input. Expected a number, hex/byte string or an ID (ULID, UUID, ObjectId, KSUID, snowflake).';
  const L = ['Timestamp Identify', '='.repeat(60), `Input: ${r.input}`, 'All dates are UTC; wall-clock formats are noted. Ranked by how reasonable the date is (2000 to now+5y best).', ''];
  if (!r.candidates.length) L.push('No plausible timestamp interpretation found.');
  const topScore = r.candidates.length ? r.candidates[0].score : null;
  const tied = r.candidates.filter((c) => c.score === topScore).length;
  if (tied > 1) L.push(`AMBIGUOUS: ${tied} interpretations share the top score; the input alone cannot decide between them.`, '');
  r.candidates.forEach((c, i) => {
    L.push(`${String(i + 1).padStart(3)}. [${c.score.toFixed(2)}]${c.score === topScore && tied > 1 ? ' (tie)' : ''} ${c.iso}  ${c.label}  (from ${c.source})`);
    const extra = [c.tz && c.tz !== 'UTC' ? 'zone: ' + c.tz : '', c.note].filter(Boolean).join('; ');
    if (extra) L.push(`       ${extra}`);
  });
  for (const w of r.warnings) L.push('Note: ' + w);
  return L.join('\n');
}

// ---------------------------------------------------------------------------
// catalogue
// ---------------------------------------------------------------------------
const FROM_OPTIONS = [{ value: 'iso', label: 'Date string (ISO 8601 / RFC 2822 / now)' }, ...FORMATS.map((f) => ({ value: f.id, label: f.label })),
  { value: 'ulid', label: 'ULID' }, { value: 'uuid', label: 'UUID v1 / v6 / v7' }, { value: 'objectid', label: 'MongoDB ObjectId' }, { value: 'ksuid', label: 'KSUID' },
  { value: 'firebase', label: 'Firebase push id' }, { value: 'systemtime', label: 'Windows SYSTEMTIME (16 bytes hex)' },
  ...SNOWFLAKES.map((s) => ({ value: s.id, label: s.label }))];
const TO_OPTIONS = [{ value: 'all', label: 'All formats' }, { value: 'iso', label: 'ISO 8601 UTC' }, ...FORMATS.map((f) => ({ value: f.id, label: f.label })),
  ...ID_TARGETS.map((id) => ({ value: id, label: id + ' (smallest id at that time)' }))];

export const PARAMS = {
  utilTsFrom: { type: 'select', label: 'From', description: 'Format of the input value', default: 'iso', options: FROM_OPTIONS },
  utilTsTo: { type: 'select', label: 'To', description: 'Target format', default: 'all', options: TO_OPTIONS },
  utilTsZone: { type: 'string', label: 'Source time zone', description: 'Zone for inputs without one: UTC, an offset (+02:00) or an IANA name (Europe/Warsaw)', default: 'UTC', placeholder: 'UTC' },
  utilTsOrder: { type: 'select', label: 'Date order', description: 'Order of numeric dates such as 02/01/2024', default: 'auto', options: [
    { value: 'auto', label: 'Auto (reject ambiguous)' }, { value: 'dmy', label: 'Day-month-year' }, { value: 'mdy', label: 'Month-day-year' }] },
};

export const OPS = [
  { id: 'util_timestamp_convert', name: 'Timestamp Convert', category: 'datetime', type: 'transform', func: timestampConvertOp, params: ['utilTsFrom', 'utilTsTo', 'utilTsZone', 'utilTsOrder'] },
  { id: 'util_timestamp_identify', name: 'Timestamp Identify', category: 'datetime', type: 'analysis', func: timestampIdentifyOp, params: [] },
];
