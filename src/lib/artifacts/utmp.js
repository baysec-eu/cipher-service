/**
 * utmp / wtmp / btmp / utmpx login record parser (category 'forensic_artifacts').
 *
 * Linux glibc records in both widths: 384 bytes (x86-64 and 32-bit platforms:
 * 32-bit ut_session and timeval) and 400 bytes (aarch64, s390x and other 64-bit
 * platforms: 64-bit ut_session and timeval at offset 336, address at 360), in
 * little- or big-endian byte order; and macOS utmpx records (628 bytes, file
 * starting with the "utmpx-1.00" signature record). Lists the records (runs of
 * empty records collapsed), pairs logins with logouts into sessions (like
 * `last`), lists boots and shutdowns, summarizes failed logins (btmp) by user
 * and source, and flags signs of log editing in append-only logs.
 */

import { title, section, kv, fmtSize, printable, guardOps } from '../docs/triageUtils.js';
import { readInput, Report, REPORT_LIMITS, isEmptyInput, warningLines } from './input.js';

const TYPES = { 0: 'EMPTY', 1: 'RUN_LVL', 2: 'BOOT_TIME', 3: 'NEW_TIME', 4: 'OLD_TIME', 5: 'INIT_PROCESS', 6: 'LOGIN_PROCESS', 7: 'USER_PROCESS', 8: 'DEAD_PROCESS', 9: 'ACCOUNTING', 10: 'SIGNATURE', 11: 'SHUTDOWN_TIME' };
const DEFAULT_RECORDS = 50000;

const LAYOUTS = {
  linux: { name: 'Linux glibc, 384-byte records, little-endian (x86-64, i386, 32-bit ARM)', size: 384, be: false, type: 0, pid: 4, line: [8, 32], id: [40, 4], user: [44, 32], host: [76, 256], exit: 332, session: [336, 4], sec: [340, 4], usec: [344, 4], addr: 348, linux: true },
  linux64: { name: 'Linux glibc, 400-byte records, little-endian (aarch64, ppc64le, riscv64)', size: 400, be: false, type: 0, pid: 4, line: [8, 32], id: [40, 4], user: [44, 32], host: [76, 256], exit: 332, session: [336, 8], sec: [344, 8], usec: [352, 8], addr: 360, linux: true },
  linux64be: { name: 'Linux glibc, 400-byte records, big-endian (s390x, ppc64)', size: 400, be: true, type: 0, pid: 4, line: [8, 32], id: [40, 4], user: [44, 32], host: [76, 256], exit: 332, session: [336, 8], sec: [344, 8], usec: [352, 8], addr: 360, linux: true },
  linuxbe: { name: 'Linux glibc, 384-byte records, big-endian (32-bit MIPS, PowerPC)', size: 384, be: true, type: 0, pid: 4, line: [8, 32], id: [40, 4], user: [44, 32], host: [76, 256], exit: 332, session: [336, 4], sec: [340, 4], usec: [344, 4], addr: 348, linux: true },
  macos: { name: 'macOS utmpx, 628-byte records', size: 628, be: false, user: [0, 256], id: [256, 4], line: [260, 32], pid: 292, type: 296, sec: [300, 4], usec: [304, 4], host: [308, 256] },
};

function rd(b, o, n, be, signed = true) {
  let v = 0;
  if (n <= 4) {
    for (let i = 0; i < n; i++) v = v * 256 + b[be ? o + i : o + n - 1 - i];
    if (signed && v >= 2 ** (8 * n - 1)) v -= 2 ** (8 * n);
    return v;
  }
  let x = 0n;
  for (let i = 0; i < n; i++) x = (x << 8n) | BigInt(b[be ? o + i : o + n - 1 - i]);
  if (signed && x >= 1n << 63n) x -= 1n << 64n;
  return Number(x);
}
function cstr(b, [o, n]) { let s = ''; for (let i = 0; i < n && b[o + i]; i++) s += String.fromCharCode(b[o + i]); try { return decodeURIComponent(escape(s)); } catch { return s; } }

function iso(sec, usec) {
  if (!sec) return null;
  const d = new Date(sec * 1000);
  if (isNaN(d.getTime())) return `(invalid time ${sec})`;
  return d.toISOString().slice(0, 19) + '.' + String(usec >= 0 && usec < 1e6 ? usec : 0).padStart(6, '0') + 'Z';
}

function addrOf(b, o) {
  const a = b.subarray(o, o + 16);
  if (a.every((x) => x === 0)) return '';
  if (a.subarray(4).every((x) => x === 0)) return `${a[0]}.${a[1]}.${a[2]}.${a[3]}`;
  const parts = []; for (let i = 0; i < 16; i += 2) parts.push(((a[i] << 8) | a[i + 1]).toString(16));
  return parts.join(':').replace(/(^|:)0(:0)+(:|$)/, '::');
}

const isZero = (b, o, n) => { for (let i = o; i < o + n; i++) if (b[i]) return false; return true; };

/**
 * Structural check of one record under layout L at byte offset o. Returns 0 for an
 * all-zero record, -1 when the bytes cannot be a record of this layout, 1 for a valid
 * record without a time and 2 for a valid record with a time. Valid means: type 0-11;
 * line, user and host are printable text ended by NUL with only NUL padding after it;
 * the id bytes are printable or NUL; pid 0-4194304 (the Linux pid_max ceiling); time 0 or
 * 1990-2100 and microseconds below 1,000,000; session non-negative; glibc's reserved
 * bytes zero.
 */
function recordState(b, o, L) {
  if (o + L.size > b.length) return -1;
  if (isZero(b, o, L.size)) return 0;
  const t = rd(b, o + L.type, 2, L.be);
  if (t < 0 || t > 11) return -1;
  const strOk = ([fo, fn]) => {
    let k = 0;
    for (; k < fn; k++) { const c = b[o + fo + k]; if (!c) break; if (c < 32 || c === 127) return false; }
    for (; k < fn; k++) if (b[o + fo + k]) return false;
    return true;
  };
  if (!strOk(L.line) || !strOk(L.user) || !strOk(L.host)) return -1;
  for (let k = 0; k < L.id[1]; k++) { const c = b[o + L.id[0] + k]; if (c && (c < 32 || c === 127)) return -1; }
  const pid = rd(b, o + L.pid, 4, L.be);
  if (pid < 0 || pid > 4194304) return -1;
  const sec = rd(b, o + L.sec[0], L.sec[1], L.be), usec = rd(b, o + L.usec[0], L.usec[1], L.be);
  if (!(sec === 0 || (sec >= 631152000 && sec < 4102444800)) || usec < 0 || usec >= 1000000) return -1;
  if (L.linux) {
    if (rd(b, o + L.session[0], L.session[1], L.be) < 0) return -1;
    const r0 = L.addr + 16;
    for (let k = r0; k < L.size; k++) if (b[o + k]) return -1;
  }
  // 4: type 0 (EMPTY) with other fields still set - a well-formed record, but no evidence for detection
  if (t === 0) return 4;
  // 3: strong evidence - a login-type record (1-9) with a time and some text
  if (sec && t <= 9 && (b[o + L.line[0]] || b[o + L.user[0]] || b[o + L.host[0]])) return 3;
  return sec ? 2 : 1;
}

/**
 * Evidence for layout L with records starting at `start`: the run of leading
 * consecutive valid non-zero records (zero records do not break it), whether one of
 * them has a time, the share of valid records among the first `limit` non-zero ones,
 * and whether the run reaches the end of the data.
 */
function evidence(b, L, start, limit = 64) {
  let run = 0, broken = false, seen = 0, ok = 0, timed = false, strong = 0, win = 0, winOk = 0, bad = 0, frozen = false, o = start;
  for (; o + L.size <= b.length && seen < limit; o += L.size) {
    const st = recordState(b, o, L);
    if (st === 0 || st === 4) continue; // zero records and non-blank EMPTY records are neutral evidence
    seen++;
    // the score window: the first 16 non-zero records, closed early at a fragment boundary
    // (two invalid records in a row after at least 8 valid ones)
    if (!frozen && win < 16) { win++; if (st > 0) { winOk++; bad = 0; } else if (++bad >= 2 && winOk >= 8) { frozen = true; win -= 2; } }
    if (st > 0) { ok++; if (st === 3) strong++; if (!broken) { run++; if (st >= 2) timed = true; } } else broken = true;
  }
  const toEnd = !broken && o + L.size > b.length;
  return { run, timed, strong, score: win ? winOk / win : 0, seen, toEnd };
}

// signatures of other formats, checked before any record search
const FOREIGN = [['FILE', 0], ['BAAD', 0], ['MZ', 0], ['PK\x03\x04', 0], ['SQLite format 3', 0], ['regf', 0], ['ElfFile', 0], ['ElfChnk', 0], ['MDMP', 0], ['\x7fELF', 0], ['SCCA', 4], ['MAM', 0], ['\xd0\xcf\x11\xe0', 0], ['hbin', 0], ['%PDF', 0], ['\x1f\x8b', 0], ['7z\xbc\xaf', 0], ['Rar!', 0], ['\x89PNG', 0], ['\xff\xd8\xff', 0], ['GIF8', 0], ['L\x00\x00\x00\x01\x14\x02\x00', 0]];
function foreignMagic(b) {
  for (const [m, at] of FOREIGN) { let hit = b.length >= at + m.length; for (let i = 0; hit && i < m.length; i++) if (b[at + i] !== m.charCodeAt(i)) hit = false; if (hit) return m; }
  return null;
}

/**
 * Enough evidence to accept: at least 3 strong records (login types with a time and text) and 80% of the
 * first 16 non-zero records valid; or, aligned, a file of exactly 2 records that are both strong.
 */
function accepted(e, b, L, off) {
  if (e.score < 0.8) return false;
  if (e.strong >= 3) return true;
  // exactly two non-zero records, both strong, the rest zero-filled slots and at most a partial record
  return e.strong === 2 && e.seen === 2 && e.score === 1 && e.toEnd;
}

/**
 * Pick the record layout and the offset of the first whole record. Known foreign
 * signatures are rejected first. The aligned read (offset 0) is preferred; when it
 * lacks evidence every offset modulo the record size is tried for every Linux layout
 * (a carved or rotated file can begin mid-record). Returns {fmt, offset, score} or null.
 */
export function detectLayout(b) {
  let sig = ''; for (let i = 0; i < 10 && i < b.length; i++) sig += String.fromCharCode(b[i]);
  if (sig === 'utmpx-1.00') return { fmt: 'macos', offset: 0, score: 1 };
  if (foreignMagic(b)) return null;
  const linux = Object.keys(LAYOUTS).filter((k) => k !== 'macos');
  const rank = (x) => x.strong * 1e7 + x.run * 1e4 + x.score * 1e3 + (x.offset === 0 ? 1 : 0) + (b.length % LAYOUTS[x.fmt].size === (x.offset % LAYOUTS[x.fmt].size) ? 0.5 : 0);
  let best = null;
  for (const k of linux) {
    const e = evidence(b, LAYOUTS[k], 0);
    const c = { fmt: k, offset: 0, ...e };
    if (accepted(e, b, LAYOUTS[k], 0) && (!best || rank(c) > rank(best))) best = c;
  }
  if (!best || best.score < 0.8) {
    for (const k of linux) {
      const L = LAYOUTS[k];
      for (let off = 1; off < L.size && off + 3 * L.size <= b.length; off++) {
        { const s0 = recordState(b, off, L); if (s0 <= 0 || s0 === 4) continue; }
        const e = evidence(b, L, off);
        const c = { fmt: k, offset: off, ...e };
        if (accepted(e, b, L, off) && (!best || rank(c) > rank(best))) best = c;
      }
    }
  }
  return best;
}
/** True when some Linux layout reads exactly one strong record and nothing invalid (for the refusal message). */
function singleRecord(b) {
  for (const k of Object.keys(LAYOUTS)) {
    if (k === 'macos') continue;
    const L = LAYOUTS[k];
    for (let off = 0; off < L.size && off + L.size <= b.length; off++) {
      if (recordState(b, off, L) !== 3) continue;
      const e = evidence(b, L, off);
      if (e.strong === 1 && e.seen === 1 && b.length - off < 2 * L.size) return { fmt: k, offset: off, score: 1 };
    }
  }
  return null;
}
/** An aligned Linux layout with at least 2 strong records but too many invalid ones (for the refusal message). */
function damagedCandidate(b) {
  let best = null;
  for (const k of Object.keys(LAYOUTS)) {
    if (k === 'macos') continue;
    const L = LAYOUTS[k], e = evidence(b, L, 0, 16);
    if (e.strong >= 2 && (!best || e.strong > best.strong)) best = { fmt: k, offset: 0, score: e.score, name: `${L.size}-byte ${L.be ? 'big' : 'little'}-endian Linux`, strong: e.strong, ok: Math.round(e.score * Math.min(e.seen, 16)), n: Math.min(e.seen, 16) };
  }
  return best;
}
export function detectFormat(b) { const d = detectLayout(b); detectFormat.score = d ? d.score : 0; return d ? d.fmt : null; }

/**
 * Parse login records. opts.keep(i) decides which records are kept in res.records
 * (default all); counts, time range, sessions (newest opts.sessionLimit) and
 * integrity findings are computed over every record in one pass.
 */
export function parseUtmp(b, format = 'auto', opts = {}) {
  const res = { ok: false, warnings: [], findings: [], records: [], counts: {}, zeros: 0, total: 0, tmin: Infinity, tmax: -Infinity };
  const keep = typeof opts.keep === 'function' ? opts.keep : () => true;
  const onRecord = typeof opts.onRecord === 'function' ? opts.onRecord : null;
  const sessionLimit = opts.sessionLimit > 0 ? opts.sessionLimit : Infinity;
  let det = LAYOUTS[format] ? { fmt: format, offset: 0, score: 1 } : detectLayout(b);
  if (!det && !isZero(b, 0, b.length) && !foreignMagic(b)) {
    // weaker evidence is shown with a caveat instead of refused: one strong record, or a damaged file
    const one = singleRecord(b);
    const nm = (k) => `${LAYOUTS[k].size}-byte ${LAYOUTS[k].be ? 'big' : 'little'}-endian Linux`;
    if (one) { det = one; res.caveat = `only 1 record - layout assumed: ${nm(one.fmt)}; choose the layout to override`; }
    else {
      const dmg = damagedCandidate(b);
      if (dmg) { det = { ...dmg, score: 1 }; res.caveat = `${dmg.ok} of ${dmg.n} records valid - damaged file, layout assumed: ${dmg.name}; choose the layout to override`; }
    }
  }
  if (!det) {
    const allZero = isZero(b, 0, b.length);
    res.error = allZero ? `Not a utmp/wtmp/btmp/utmpx file with content: all ${b.length} bytes are zero.` : `Not a recognised utmp/wtmp/btmp/utmpx file: no record layout (384- or 400-byte Linux, either byte order, any starting offset; 628-byte macOS) gives records with plausible types, times and text. Choose the record layout explicitly to force one.`;
    return res;
  }
  const fmt = det.fmt;
  const L = LAYOUTS[fmt];
  res.format = fmt; res.layout = L; res.offset = det.offset;
  if (det.offset) res.alignment = `records start at offset ${det.offset} (the file begins mid-record; the first ${det.offset} bytes are skipped)`;
  const lowScore = !LAYOUTS[format] && fmt !== 'macos' && det.score < 0.8;
  const base = det.offset;
  const append = fmt !== 'macos';
  const sessions = [];
  let sessionCount = 0;
  const open = new Map();
  const pushSession = (x) => { sessions.push(x); sessionCount++; if (sessions.length > sessionLimit * 2) sessions.splice(0, sessions.length - sessionLimit); };
  let seenLive = false, zeroRunStart = -1, prev = null, backwards = 0;
  const holeRuns = [];
  const btmp = { possible: true, by: new Map() };
  res.unparsed = 0; res.realigned = []; res.type0Set = 0; const type0At = [];
  const unparsedAt = [];
  let i = 0, o = base, cooldown = 0;
  /** After a record that does not fit the layout: does a different alignment start within the next two record lengths? */
  const realign = (from) => {
    for (let p = from + 1; p < from + 2 * L.size && p + L.size <= b.length; p++) {
      if ((p - from) % L.size === 0) continue;
      { const s0 = recordState(b, p, L); if (s0 <= 0 || s0 === 4) continue; }
      const e = evidence(b, L, p, 8);
      if (e.timed && e.strong >= 2 && (e.run >= 3 || (e.run >= 2 && e.toEnd))) return p;
    }
    return -1;
  };
  for (; o + L.size <= b.length; i++) {
    const st = L.linux ? recordState(b, o, L) : (isZero(b, o, L.size) ? 0 : 1);
    if (st === 0) {
      res.zeros++;
      if (zeroRunStart < 0) zeroRunStart = i;
      if (keep(i)) res.records.push({ index: i, offset: o, zero: true });
      if (onRecord) onRecord({ index: i, offset: o, zero: true });
      o += L.size; continue;
    }
    if (st < 0) {
      // non-empty bytes that are not a record of this layout: never shown as EMPTY; a fragment boundary
      // (another alignment taking over) is searched for, at most once per 64 records while nothing fits
      let size = L.size;
      if (cooldown <= 0) {
        const p = realign(o);
        if (p > o) { size = p - o; res.realigned.push(p); } else cooldown = 64;
      } else cooldown--;
      res.unparsed++; if (unparsedAt.length < 1000) unparsedAt.push(i);
      const u = { index: i, offset: o, unparsed: true, size };
      if (keep(i)) res.records.push(u);
      if (onRecord) onRecord(u);
      o += size; continue;
    }
    cooldown = 0;
    // a blanked run counts as a gap only between two strong records (login records with a time and text)
    if (st === 4) { res.type0Set++; if (type0At.length < 50) type0At.push(i); }
    if (st === 3) { if (zeroRunStart >= 0 && seenLive && append) holeRuns.push([zeroRunStart, i - 1]); zeroRunStart = -1; seenLive = true; }
    const r = b.subarray(o, o + L.size);
    const type = rd(r, L.type, 2, L.be);
    const rec = {
      index: i, offset: o, type, typeName: st === 4 ? 'EMPTY (type 0) with fields still set' : TYPES[type] || `type ${type}`, pid: rd(r, L.pid, 4, L.be),
      line: cstr(r, L.line), id: cstr(r, L.id), user: cstr(r, L.user), host: cstr(r, L.host),
      sec: rd(r, L.sec[0], L.sec[1], L.be), usec: rd(r, L.usec[0], L.usec[1], L.be),
    };
    rec.time = iso(rec.sec, rec.usec);
    if (L.linux) { rec.exitTerm = rd(r, L.exit, 2, L.be); rec.exitCode = rd(r, L.exit + 2, 2, L.be); rec.session = rd(r, L.session[0], L.session[1], L.be); rec.addr = addrOf(r, L.addr); }
    if (!TYPES[type] && res.warnings.length < 1000) res.warnings.push(`record ${i}: unknown type ${type}`);
    res.counts[rec.typeName] = (res.counts[rec.typeName] || 0) + 1;
    if (rec.sec) { const t = rec.sec * 1e6 + (rec.usec >= 0 && rec.usec < 1e6 ? rec.usec : 0); if (t < res.tmin) { res.tmin = t; res.tminText = rec.time; } if (t > res.tmax) { res.tmax = t; res.tmaxText = rec.time; } }
    if (append && rec.sec) {
      if (prev && rec.sec < prev.sec - 1) {
        backwards++;
        if (backwards <= 1000) res.findings.push(`time goes backwards at record ${i}: ${rec.time} after ${prev.time} (record ${prev.index}); in an append-only wtmp/btmp this suggests edited or spliced records, or a clock change (see NEW_TIME/OLD_TIME records)`);
      }
      prev = { sec: rec.sec, time: rec.time, index: i };
    }
    if (type === 7) { const x = { user: rec.user, line: rec.line, host: rec.host || rec.addr || '', start: { sec: rec.sec, time: rec.time }, end: null }; pushSession(x); open.set(rec.line, x); }
    else if (type === 8 && open.has(rec.line)) { open.get(rec.line).end = { sec: rec.sec, time: rec.time }; open.delete(rec.line); }
    else if (type === 2 || (type === 1 && rec.user === 'shutdown') || type === 11) {
      for (const x of open.values()) x.end = { sec: rec.sec, time: rec.time, crash: type === 2 };
      open.clear();
      pushSession({ system: { typeName: rec.typeName, time: rec.time, host: rec.host } });
    }
    if (type === 6 || type === 7) { const k = `${rec.user || '(empty)'} from ${rec.host || rec.addr || '(local)'}`; if (btmp.by.size < 100000 || btmp.by.has(k)) btmp.by.set(k, (btmp.by.get(k) || 0) + 1); }
    else btmp.possible = false;
    if (keep(i)) res.records.push(rec);
    if (onRecord) onRecord(rec);
    o += L.size;
  }
  res.total = i;
  if (b.length - o > 0 && onRecord) onRecord({ index: i, offset: o, partial: true, size: b.length - o });
  if (b.length - o > 0) res.warnings.push(`file ends with a partial record of ${b.length - o} byte${b.length - o === 1 ? '' : 's'} (truncated or not a ${L.size}-byte-record file)`);
  if (lowScore && !res.realigned.length) res.warnings.push(`only ${Math.round(Math.min(1, det.score) * 100)}% of the sampled records look valid under this layout: the file is damaged or uses another layout (choose one explicitly to compare)`);
  for (const p of res.realigned) res.findings.push(`alignment changes at offset ${p} (fragment boundary): records from there are read at the new alignment; the bytes before it are listed as unparsed`);
  if (res.type0Set) res.findings.push(`${res.type0Set} record(s) have type 0 (EMPTY) while their other fields are still set (records ${type0At.join(', ')}${res.type0Set > 50 ? ', ...' : ''}): blanking only the type is one way an entry is cleared; the remaining fields show what it held`);
  if (res.unparsed) res.findings.push(`${res.unparsed} block(s) of non-empty bytes are not records of this layout (listed as "unparsed"; records ${unparsedAt.slice(0, 50).join(', ')}${res.unparsed > 50 ? ', ...' : ''}): damage, overwritten data or another format`);
  if (sessions.length > sessionLimit) sessions.splice(0, sessions.length - sessionLimit);
  res.sessions = sessions.reverse();
  res.sessionCount = sessionCount;
  res.btmp = btmp.possible && i > res.zeros + res.unparsed ? btmp.by : null;
  if (fmt === 'macos') { res.slotReuse = true; res.ok = true; return res; }
  if (backwards > 1000) res.findings.push(`time goes backwards ${backwards} times in total; the first 1000 are listed`);
  if (holeRuns.length) {
    const nHoles = holeRuns.reduce((acc, [s2, e]) => acc + e - s2 + 1, 0);
    const listed = holeRuns.slice(0, 1000).map(([s2, e]) => (s2 === e ? s2 : s2 + '-' + e)).join(', ');
    res.findings.unshift(`${nHoles} zero-filled record(s) in ${holeRuns.length} run(s) between valid records (records ${listed}${holeRuns.length > 1000 ? `; ${holeRuns.length - 1000} further runs not listed` : ''}): login-record cleaners blank entries this way; a utmp file reuses slots legitimately, a wtmp/btmp file only appends`);
  }
  res.ok = true;
  return res;
}

function dur(a, b) {
  const s = Math.max(0, b - a);
  const d = Math.floor(s / 86400), h = Math.floor((s % 86400) / 3600), m = Math.floor((s % 3600) / 60);
  return (d ? d + 'd ' : '') + String(h).padStart(2, '0') + ':' + String(m).padStart(2, '0');
}

export function utmpParse(input, utmpFormat, utmpMaxRecords, utmpOffset) {
  if (isEmptyInput(input)) return 'Error: no input bytes supplied.';
  let b; try { b = readInput(input, (h) => detectFormat(h) !== null); } catch (e) { return 'Error: could not decode input bytes: ' + e.message; }
  if (!b || !b.length) return 'Error: no input bytes supplied.';
  const unset = utmpMaxRecords === undefined || utmpMaxRecords === null || utmpMaxRecords === '';
  const max = unset ? DEFAULT_RECORDS : Number(utmpMaxRecords) > 0 ? Math.floor(Number(utmpMaxRecords)) : 0;
  const skip = Number(utmpOffset) > 0 ? Math.floor(Number(utmpOffset)) : 0;
  const R = new Report(); // created first: it takes the input-decoding note
  // record lines are streamed into their own report while parsing (nothing is kept), so "0 = all" costs
  // the report size, not the file size; zero-filled runs collapse into one line
  const body = new Report();
  let last = skip - 1, bodyFull = false, zr = null;
  const lastOf = []; // index of the last record covered by each body line
  const inWin = (i) => i >= skip && (!max || i < skip + max);
  const flushZero = () => {
    if (!zr) return;
    const line = zr.s === zr.e ? `  #${zr.s} @0x${zr.o.toString(16)}  (zero-filled)` : `  #${zr.s}-${zr.e} @0x${zr.o.toString(16)}  (${zr.e - zr.s + 1} zero-filled records)`;
    if (body.push(line)) { last = zr.e; lastOf.push(last); } else bodyFull = true;
    zr = null;
  };
  const onRecord = (r) => {
    if (bodyFull) return;
    if (!inWin(r.index)) { flushZero(); return; }
    if (r.zero) { if (zr) zr.e = r.index; else zr = { s: r.index, e: r.index, o: r.offset }; return; }
    flushZero(); if (bodyFull) return;
    if (r.partial) { flushZero(); if (!bodyFull && !body.push(`  @0x${r.offset.toString(16)}  trailing partial record (${r.size} byte${r.size === 1 ? '' : 's'})`)) bodyFull = true; return; }
    if (r.unparsed) { if (body.push(`  #${r.index} @0x${r.offset.toString(16)}  unparsed (${r.size} bytes)`)) { last = r.index; lastOf.push(last); } else bodyFull = true; return; }
    const line = `  #${r.index} ${r.typeName.padEnd(13)} ${r.time || '(no time)'}  user "${printable(r.user)}"  line "${printable(r.line)}"  id "${printable(r.id)}"  pid ${r.pid}` + (r.host ? `  host "${printable(r.host)}"` : '') + (r.addr ? `  addr ${r.addr}` : '') + (r.type === 8 && r.exitTerm !== undefined ? `  exit ${r.exitTerm}/${r.exitCode}` : '');
    if (body.push(line)) { last = r.index; lastOf.push(last); } else bodyFull = true;
  };
  const res = parseUtmp(b, utmpFormat || 'auto', { keep: () => false, onRecord, sessionLimit: max || 0 });
  flushZero();
  if (res.error) return 'Error: ' + res.error;
  const L = [];
  title(L, 'Login Records (utmp / wtmp / btmp / utmpx)');
  if (res.caveat) L.push('Caveat: ' + res.caveat);
  kv(L, 'File size', fmtSize(b.length));
  kv(L, 'Layout', res.layout.name);
  if (res.alignment) kv(L, 'Alignment', res.alignment);
  if (res.slotReuse) kv(L, 'Notes', 'utmpx holds current sessions only (slots are reused); login history is kept elsewhere');
  const parts = Object.entries(res.counts).map(([k, v]) => v + ' ' + k);
  if (res.zeros) parts.push(res.zeros + ' zero-filled');
  if (res.unparsed) parts.push(res.unparsed + ' unparsed');
  kv(L, 'Records', `${res.total}` + (parts.length ? ` (${parts.join(', ')})` : ''));
  if (res.tmin !== Infinity) kv(L, 'Time range', `${res.tminText} - ${res.tmaxText}`);
  section(L, 'Integrity');
  if (res.slotReuse) L.push('  not assessed: utmpx reuses slots, so record order and blank slots are not tampering indicators');
  else if (res.findings.length) for (const f of res.findings) L.push('  - ' + f); else L.push('  no zero-filled gaps; timestamps never go backwards');
  for (const l of L) if (!R.push(l)) break;
  if (res.sessionCount && !R.full) {
    R.push('', 'Sessions (newest first, as `last` shows them)', '-'.repeat(60));
    if (res.sessions.length < res.sessionCount) R.push(`Showing sessions 0-${res.sessions.length - 1} of ${res.sessionCount} (newest first). Set Max records = ${res.sessionCount} or more to list them all.`);
    for (const s of res.sessions) {
      let line;
      if (s.system) line = `  ${s.system.typeName === 'BOOT_TIME' ? 'system boot' : 'shutdown'.padEnd(11)}  ${s.system.time || '-'}${s.system.host ? '  kernel ' + printable(s.system.host) : ''}`;
      else {
        const end = s.end ? (s.end.crash ? 'crash (boot without logout)' : s.end.time) : 'still logged in (no logout record)';
        line = `  ${printable(s.user).padEnd(12)} ${printable(s.line).padEnd(10)} ${printable(s.host).padEnd(20)} ${s.start.time} - ${end}${s.end && !s.end.crash && s.end.sec ? '  (' + dur(s.start.sec, s.end.sec) + ')' : ''}`;
      }
      if (!R.push(line)) break;
    }
  }
  if (res.btmp && !R.full) {
    R.push('', 'If this is btmp (failed logins): attempts by user and source', '-'.repeat(60));
    for (const [k, v] of [...res.btmp.entries()].sort((x, y) => y[1] - x[1])) if (!R.push(`  ${String(v).padStart(6)}  ${printable(k)}`)) break;
  }
  if (!R.full) {
    R.push('', `Records (file order${skip ? ', from record ' + skip : ''}; runs of zero-filled records shown as one line)`, '-'.repeat(60));
    for (let j = 0; j < body.lines.length; j++) if (!R.push(body.lines[j])) { bodyFull = true; last = j ? lastOf[j - 1] : skip - 1; break; }
    R.stopped = false;
    R.page(skip, Math.max(0, Math.min(res.total, last + 1) - skip), res.total);
    if (bodyFull) R.push('', 'Output stopped at the report size limit (see the paging line at the top).');
  }
  R.stopped = false;
  R.pushAll(warningLines(res.warnings, printable));
  return R.toString();
}

export const OPS = guardOps([
  { id: 'utmp_parse', name: 'utmp / wtmp Parse', category: 'forensic_artifacts', func: utmpParse, params: ['utmpFormat', 'utmpMaxRecords', 'utmpOffset'] },
]);
export const PARAMS = {
  utmpFormat: {
    type: 'select', label: 'Record layout', description: 'Linux glibc (utmp, wtmp, btmp) or macOS utmpx; auto detects from size and content', default: 'auto',
    options: [{ value: 'auto', label: 'Auto-detect' }, { value: 'linux', label: 'Linux 384 bytes, little-endian' }, { value: 'linux64', label: 'Linux 400 bytes, little-endian (aarch64)' }, { value: 'linux64be', label: 'Linux 400 bytes, big-endian (s390x)' }, { value: 'linuxbe', label: 'Linux 384 bytes, big-endian' }, { value: 'macos', label: 'macOS utmpx (628 bytes)' }],
  },
  utmpMaxRecords: { type: 'number', label: 'Max records', description: 'Records to list per page (0 = all, still capped by the report size limit)', default: 50000 },
  utmpOffset: { type: 'number', label: 'Offset', description: 'Records to skip before listing', default: 0 },
};
