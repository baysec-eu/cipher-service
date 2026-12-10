/**
 * Audio-adjacent formats parsed at the byte level for hidden data:
 *   - Standard MIDI files: tracks, notes with durations, velocity LSB stream,
 *     zero-velocity / orphan note-ons, SysEx, text / lyric / marker events,
 *     program changes, notes -> letters helpers
 *   - Tracker modules (MOD, XM, S3M, IT / MPTM): title, sample and instrument
 *     names (classic message spots), IT song message, orders, unused patterns,
 *     data after the end
 *   - DeepSound container header detection and its password-hash line
 *   - MP3 Layer III side information: part2_3_length parity and other
 *     per-granule fields as bit streams, header bit sequences
 */

import { mp3Structure, mpegHeader } from '../stegformats/containers.js';

const latin1 = new TextDecoder('latin1');
const str = (b, s, e) => latin1.decode(b.subarray(Math.max(0, s), Math.min(b.length, e)));
const cstr = (b, s, len) => str(b, s, s + len).replace(/\0[\s\S]*$/, '');
const u16le = (b, o) => (o + 1 < b.length ? b[o] | (b[o + 1] << 8) : 0);
const u32le = (b, o) => (o + 3 < b.length ? (b[o] | (b[o + 1] << 8) | (b[o + 2] << 16) | (b[o + 3] << 24)) >>> 0 : 0);
const u16be = (b, o) => (o + 1 < b.length ? (b[o] << 8) | b[o + 1] : 0);
const u32be = (b, o) => (o + 3 < b.length ? ((b[o] << 24) | (b[o + 1] << 16) | (b[o + 2] << 8) | b[o + 3]) >>> 0 : 0);

// ===========================================================================
// MIDI
// ===========================================================================
const NOTE_NAMES = ['C', 'C#', 'D', 'D#', 'E', 'F', 'F#', 'G', 'G#', 'A', 'A#', 'B'];
export const midiNoteName = (n) => `${NOTE_NAMES[n % 12]}${Math.floor(n / 12) - 1}`;
const META_NAMES = { 0: 'Sequence number', 1: 'Text', 2: 'Copyright', 3: 'Track name', 4: 'Instrument name', 5: 'Lyric', 6: 'Marker', 7: 'Cue point', 8: 'Program name', 9: 'Device name', 0x20: 'Channel prefix', 0x21: 'Port', 0x2f: 'End of track', 0x51: 'Tempo', 0x54: 'SMPTE offset', 0x58: 'Time signature', 0x59: 'Key signature', 0x7f: 'Sequencer specific' };

/**
 * Parse a Standard MIDI File (also RIFF RMID). Returns { ok, format, ntracks,
 * division, tracks: [{ name, events, bytes }], notes: [{ track, channel, note,
 * name, velocity, offVelocity, startTick, endTick, durationTicks, start, duration }],
 * texts, sysex, programs, zeroVelocityOrphans, warnings }.
 */
export function parseMidi(bytes) {
  let b = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  const warnings = [];
  if (str(b, 0, 4) === 'RIFF' && str(b, 8, 12) === 'RMID') {
    let o = 12;
    while (o + 8 <= b.length) { if (str(b, o, o + 4) === 'data') { b = b.subarray(o + 8, o + 8 + u32le(b, o + 4)); break; } o += 8 + u32le(b, o + 4) + (u32le(b, o + 4) & 1); }
  }
  const start = str(b, 0, 4) === 'MThd' ? 0 : b.indexOf(0x4d) >= 0 ? findStr(b, 'MThd') : -1;
  if (start < 0) return { ok: false, error: 'no MThd header (not a Standard MIDI File)' };
  if (start > 0) warnings.push(`${start} bytes before the MThd header`);
  const hl = u32be(b, start + 4);
  const format = u16be(b, start + 8), ntracks = u16be(b, start + 10), division = u16be(b, start + 12);
  const tpq = division & 0x8000 ? null : division;
  let o = start + 8 + hl;
  const tracks = [];
  const raw = [];
  while (o + 8 <= b.length) {
    const id = str(b, o, o + 4);
    let len = u32be(b, o + 4);
    if (o + 8 + len > b.length) { warnings.push(`chunk ${id} at ${o} truncated (${len} declared, ${b.length - o - 8} present)`); len = b.length - o - 8; }
    if (id === 'MTrk') raw.push({ off: o + 8, len });
    else warnings.push(`non-track chunk "${id.replace(/[^\x20-\x7e]/g, '.')}" (${len} bytes) at ${o}`);
    o += 8 + len;
  }
  if (o < b.length) warnings.push(`${b.length - o} bytes after the last chunk`);
  if (raw.length !== ntracks) warnings.push(`header declares ${ntracks} tracks, found ${raw.length}`);
  const allEvents = [];
  raw.forEach((t, ti) => {
    const ev = [];
    let p = t.off;
    const end = t.off + t.len;
    let tick = 0, status = 0, guard = 0;
    const vlq = () => { let v = 0; for (let k = 0; k < 4 && p < end; k++) { const c = b[p++]; v = (v << 7) | (c & 0x7f); if (!(c & 0x80)) return v; } return v; };
    while (p < end && guard++ < 5e6) {
      const delta = vlq();
      tick += delta;
      if (p >= end) break;
      let st = b[p];
      if (st & 0x80) p++; else if (!status) { warnings.push(`track ${ti}: data byte without running status at ${p}`); p++; continue; } else st = status;
      if (st === 0xff) {
        const type = b[p++];
        const l = vlq();
        const data = b.subarray(p, Math.min(end, p + l));
        p += l;
        const e = { track: ti, tick, delta, kind: 'meta', type, name: META_NAMES[type] || `meta 0x${type.toString(16)}`, data };
        if (type >= 1 && type <= 9) e.text = latin1.decode(data);
        if (type === 0x51 && data.length >= 3) e.tempo = (data[0] << 16) | (data[1] << 8) | data[2];
        ev.push(e);
        if (type === 0x2f) break;
        status = 0;
      } else if (st === 0xf0 || st === 0xf7) {
        const l = vlq();
        ev.push({ track: ti, tick, delta, kind: 'sysex', status: st, data: b.subarray(p, Math.min(end, p + l)) });
        p += l;
        status = 0;
      } else {
        const hi = st & 0xf0, ch = st & 15;
        status = st;
        const n = hi === 0xc0 || hi === 0xd0 ? 1 : 2;
        const d1 = b[p], d2 = n === 2 ? b[p + 1] : 0;
        p += n;
        ev.push({ track: ti, tick, delta, kind: 'channel', status: st, type: hi, channel: ch, d1, d2 });
      }
    }
    tracks.push({ index: ti, events: ev, bytes: t.len, name: (ev.find((e) => e.kind === 'meta' && e.type === 3) || {}).text || '' });
    allEvents.push(...ev);
  });
  // tempo map
  const tempos = allEvents.filter((e) => e.kind === 'meta' && e.type === 0x51).sort((a, c) => a.tick - c.tick);
  const tickToSec = (tk) => {
    if (!tpq) { const fps = 256 - (division >> 8), tpf = division & 0xff; return tk / (fps * tpf); }
    let sec = 0, last = 0, tempo = 500000;
    for (const t of tempos) { if (t.tick >= tk) break; sec += (t.tick - last) * tempo / tpq / 1e6; last = t.tick; tempo = t.tempo; }
    return sec + (tk - last) * tempo / tpq / 1e6;
  };
  // notes
  const notes = [];
  const orphans = [];
  for (const t of tracks) {
    const open = new Map();
    for (const e of t.events) {
      if (e.kind !== 'channel') continue;
      const key = e.channel * 128 + e.d1;
      if (e.type === 0x90 && e.d2 > 0) {
        if (!open.has(key)) open.set(key, []);
        open.get(key).push(e);
      } else if (e.type === 0x80 || (e.type === 0x90 && e.d2 === 0)) {
        const q = open.get(key);
        if (q && q.length) {
          const on = q.shift();
          notes.push({ track: t.index, channel: e.channel, note: e.d1, name: midiNoteName(e.d1), velocity: on.d2, offVelocity: e.type === 0x80 ? e.d2 : 0, startTick: on.tick, endTick: e.tick, durationTicks: e.tick - on.tick });
        } else orphans.push({ track: t.index, channel: e.channel, note: e.d1, tick: e.tick, kind: e.type === 0x90 ? 'note-on velocity 0 without an open note' : 'note-off without an open note', offVelocity: e.d2 });
      }
    }
    for (const q of open.values()) for (const on of q) notes.push({ track: t.index, channel: on.channel, note: on.d1, name: midiNoteName(on.d1), velocity: on.d2, offVelocity: null, startTick: on.tick, endTick: null, durationTicks: null, unterminated: true });
  }
  notes.sort((a, c) => a.startTick - c.startTick || a.track - c.track || a.channel - c.channel || a.note - c.note);
  for (const n of notes) { n.start = tickToSec(n.startTick); n.duration = n.endTick == null ? null : tickToSec(n.endTick) - n.start; }
  const texts = allEvents.filter((e) => e.kind === 'meta' && e.text != null).map((e) => ({ track: e.track, tick: e.tick, type: e.name, text: e.text }));
  const sysex = allEvents.filter((e) => e.kind === 'sysex').map((e) => ({ track: e.track, tick: e.tick, status: e.status, data: e.data }));
  const programs = allEvents.filter((e) => e.kind === 'channel' && e.type === 0xc0).map((e) => ({ track: e.track, tick: e.tick, channel: e.channel, program: e.d1 }));
  const controllers = allEvents.filter((e) => e.kind === 'channel' && e.type === 0xb0).map((e) => ({ track: e.track, tick: e.tick, channel: e.channel, controller: e.d1, value: e.d2 }));
  const seqSpecific = allEvents.filter((e) => e.kind === 'meta' && e.type === 0x7f).map((e) => ({ track: e.track, tick: e.tick, data: e.data }));
  return { ok: true, format, ntracks, division, ticksPerQuarter: tpq, tracks, notes, texts, sysex, programs, controllers, seqSpecific, zeroVelocityOrphans: orphans, warnings };
}

function findStr(b, s) {
  outer: for (let i = 0; i + s.length <= b.length; i++) { for (let k = 0; k < s.length; k++) if (b[i + k] !== s.charCodeAt(k)) continue outer; return i; }
  return -1;
}

/**
 * MIDI hidden-channel extraction. source: 'velocity-lsb' | 'velocity' |
 * 'note' | 'note-name' | 'duration-lsb' | 'duration' | 'program' |
 * 'delta-lsb' | 'sysex' | 'controller'. Returns { bits?, values?, text }.
 */
export function midiChannelData(m, source = 'velocity-lsb') {
  const n = m.notes;
  const chars = (vals) => vals.map((v) => (v >= 32 && v < 127 ? String.fromCharCode(v) : '.')).join('');
  switch (source) {
    case 'velocity-lsb': { const bits = n.map((x) => x.velocity & 1); return { bits, text: bitsText(bits) }; }
    case 'velocity': { const v = n.map((x) => x.velocity); return { values: v, text: chars(v) }; }
    case 'note': { const v = n.map((x) => x.note); return { values: v, text: chars(v) }; }
    case 'note-name': return { values: n.map((x) => x.note), text: n.map((x) => x.name).join(' ') };
    case 'duration-lsb': { const bits = n.filter((x) => x.durationTicks != null).map((x) => x.durationTicks & 1); return { bits, text: bitsText(bits) }; }
    case 'duration': { const v = n.filter((x) => x.durationTicks != null).map((x) => x.durationTicks); return { values: v, text: chars(v) }; }
    case 'program': { const v = m.programs.map((p) => p.program); return { values: v, text: chars(v) }; }
    case 'controller': { const v = m.controllers.map((c) => c.value); return { values: v, text: chars(v) }; }
    case 'delta-lsb': {
      const bits = [];
      for (const t of m.tracks) for (const e of t.events) if (e.kind === 'channel' && e.type === 0x90 && e.d2 > 0) bits.push(e.delta & 1);
      return { bits, text: bitsText(bits) };
    }
    case 'sysex': { const all = []; for (const s of m.sysex) all.push(...s.data); return { values: all, text: chars(all) }; }
    default: return { text: '' };
  }
}

function bitsText(bits) {
  let s = '';
  for (let i = 0; i + 8 <= bits.length; i += 8) {
    let v = 0;
    for (let k = 0; k < 8; k++) v = (v << 1) | bits[i + k];
    s += v >= 32 && v < 127 ? String.fromCharCode(v) : '.';
  }
  return s;
}

// ===========================================================================
// Tracker modules
// ===========================================================================
const MOD_SIGS = { 'M.K.': 4, 'M!K!': 4, 'M&K!': 4, 'FLT4': 4, 'FLT8': 8, '4CHN': 4, '6CHN': 6, '8CHN': 8, 'CD81': 8, 'OKTA': 8, 'OCTA': 8, 'FA04': 4, 'FA06': 6, 'FA08': 8 };

/**
 * Parse a tracker module. Returns { ok, format, title, texts: [{ kind, index,
 * text }], samples, instruments, orders, patterns, unusedPatterns, message,
 * trailing, warnings }.
 */
export function parseTracker(bytes) {
  const b = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  if (str(b, 0, 17) === 'Extended Module: ') return parseXm(b);
  if (str(b, 0, 4) === 'IMPM') return parseIt(b);
  if (b.length >= 48 && str(b, 44, 48) === 'SCRM') return parseS3m(b);
  if (b.length >= 1084) {
    const sig = str(b, 1080, 1084);
    if (MOD_SIGS[sig] || /^\d\dC[HN]$/.test(sig) || /^\dCHN$/.test(sig)) return parseMod(b, sig);
  }
  if (b.length >= 600) {
    // 15-sample Soundtracker: plausibility check of the song length / orders
    const sl = b[470];
    if (sl >= 1 && sl <= 128) { let ok = true; for (let i = 0; i < 128; i++) if (b[472 + i] > 63) { ok = false; break; } if (ok) return parseMod(b, null); }
  }
  return { ok: false, error: 'not a recognised tracker module (MOD signature, "Extended Module: ", "SCRM" or "IMPM" expected)' };
}

function finish(r, b, end) {
  const used = new Set(r.orders.filter((o) => o < 254));
  r.unusedPatterns = [];
  for (let i = 0; i < r.patternCount; i++) if (!used.has(i)) r.unusedPatterns.push(i);
  if (end != null && end < b.length) r.trailing = { offset: end, length: b.length - end, preview: str(b, end, end + 64).replace(/[^\x20-\x7e]/g, '.') };
  return r;
}

function parseMod(b, sig) {
  const ns = sig ? 31 : 15;
  const r = { ok: true, format: sig ? `MOD (${sig})` : 'MOD (15-sample Soundtracker)', title: cstr(b, 0, 20), texts: [], samples: [], orders: [], warnings: [] };
  r.texts.push({ kind: 'title', index: 0, text: cstr(b, 0, 20) });
  let sampleBytes = 0;
  for (let i = 0; i < ns; i++) {
    const o = 20 + i * 30;
    const s = { index: i + 1, name: cstr(b, o, 22), length: u16be(b, o + 22) * 2, finetune: b[o + 24] & 15, volume: b[o + 25], loopStart: u16be(b, o + 26) * 2, loopLength: u16be(b, o + 28) * 2 };
    r.samples.push(s);
    sampleBytes += s.length;
    if (s.name) r.texts.push({ kind: 'sample name', index: i + 1, text: s.name });
  }
  const so = 20 + ns * 30;
  r.songLength = b[so];
  r.restart = b[so + 1];
  const allOrders = Array.from(b.subarray(so + 2, so + 130));
  r.orders = allOrders.slice(0, r.songLength);
  r.channels = sig ? (MOD_SIGS[sig] || parseInt(sig, 10) || 4) : 4;
  r.patternCount = Math.max(...allOrders) + 1;
  const patStart = so + 130 + (sig ? 4 : 0);
  const patSize = 64 * r.channels * 4;
  const sampStart = patStart + r.patternCount * patSize;
  r.patternDataOffset = patStart; r.sampleDataOffset = sampStart;
  const ordersBeyond = allOrders.slice(r.songLength).filter((o) => o !== 0);
  if (ordersBeyond.length) r.warnings.push(`order table entries after the song length are not all zero: ${ordersBeyond.join(',')}`);
  const end = sampStart + sampleBytes;
  if (end > b.length) r.warnings.push(`file is ${end - b.length} bytes shorter than the samples require`);
  return finish(r, b, Math.min(end, b.length));
}

function parseXm(b) {
  const r = { ok: true, format: 'XM', title: cstr(b, 17, 20).trimEnd(), tracker: cstr(b, 38, 20).trimEnd(), texts: [], samples: [], instruments: [], orders: [], warnings: [] };
  r.version = `${b[59]}.${b[58].toString().padStart(2, '0')}`;
  r.texts.push({ kind: 'title', index: 0, text: r.title }, { kind: 'tracker name', index: 0, text: r.tracker });
  const hs = u32le(b, 60);
  const h = 60;
  r.songLength = u16le(b, h + 4); r.restart = u16le(b, h + 6); r.channels = u16le(b, h + 8); r.patternCount = u16le(b, h + 10);
  const ni = u16le(b, h + 12);
  r.orders = Array.from(b.subarray(h + 20, h + 20 + Math.min(256, r.songLength)));
  let o = h + hs;
  r.patterns = [];
  for (let i = 0; i < r.patternCount && o + 9 <= b.length; i++) {
    const phl = u32le(b, o), rows = u16le(b, o + 5), packed = u16le(b, o + 7);
    r.patterns.push({ index: i, rows, packedSize: packed, offset: o });
    o += phl + packed;
  }
  for (let i = 0; i < ni && o + 29 <= b.length; i++) {
    const isz = u32le(b, o);
    const ins = { index: i + 1, name: cstr(b, o + 4, 22).trimEnd(), samples: [] };
    const nsmp = u16le(b, o + 27);
    if (ins.name) r.texts.push({ kind: 'instrument name', index: i + 1, text: ins.name });
    let shs = 40;
    if (nsmp > 0) shs = u32le(b, o + 29) || 40;
    let p = o + (isz || 29);
    const heads = [];
    for (let s = 0; s < nsmp && p + 40 <= b.length; s++) {
      const sm = { instrument: i + 1, index: r.samples.length + 1, length: u32le(b, p), loopStart: u32le(b, p + 4), loopLength: u32le(b, p + 8), volume: b[p + 12], type: b[p + 14], name: cstr(b, p + 18, 22).trimEnd() };
      heads.push(sm); r.samples.push(sm); ins.samples.push(sm.index);
      if (sm.name) r.texts.push({ kind: 'sample name', index: sm.index, text: sm.name });
      p += shs;
    }
    for (const sm of heads) p += sm.length;
    r.instruments.push(ins);
    o = p;
    if (isz === 0) { r.warnings.push(`instrument ${i + 1} has size 0`); }
  }
  finish(r, b, Math.min(o, b.length));
  // tracker extension chunks after the module often hold the song message
  if (r.trailing) {
    const tail = b.subarray(r.trailing.offset);
    const t = str(tail, 0, tail.length);
    const k = t.indexOf('text');
    if (k >= 0) { const len = u32le(tail, k + 4); r.message = str(tail, k + 8, k + 8 + Math.min(len, tail.length)).replace(/\r/g, '\n'); r.texts.push({ kind: 'song message (extension chunk)', index: 0, text: r.message }); }
  }
  return r;
}

function parseS3m(b) {
  const r = { ok: true, format: 'S3M', title: cstr(b, 0, 28), texts: [], samples: [], orders: [], warnings: [] };
  r.texts.push({ kind: 'title', index: 0, text: r.title });
  const ordNum = u16le(b, 32), insNum = u16le(b, 34), patNum = u16le(b, 36);
  r.patternCount = patNum;
  const allOrders = Array.from(b.subarray(0x60, 0x60 + ordNum));
  r.orders = allOrders;
  const insPtr = 0x60 + ordNum, patPtr = insPtr + insNum * 2;
  let end = patPtr + patNum * 2;
  r.channels = 0;
  // 255 = unused channel; bit 7 = muted but present
  for (let c = 0; c < 32; c++) if (b[64 + c] !== 255) r.channels++;
  for (let i = 0; i < insNum; i++) {
    const p = u16le(b, insPtr + i * 2) * 16;
    if (!p || p + 80 > b.length) { r.warnings.push(`instrument ${i + 1} pointer out of range`); continue; }
    const s = { index: i + 1, type: b[p], filename: cstr(b, p + 1, 12), length: u32le(b, p + 0x10), name: cstr(b, p + 0x30, 28), magic: str(b, p + 0x4c, p + 0x50) };
    const memseg = (b[p + 0x0d] << 16) | u16le(b, p + 0x0e);
    s.dataOffset = memseg * 16;
    if (s.type === 1) {
      const flags = b[p + 0x1f];
      const bytesPer = ((flags & 2) ? 2 : 1) * ((flags & 4) ? 2 : 1);
      end = Math.max(end, s.dataOffset + s.length * bytesPer);
    }
    end = Math.max(end, p + 80);
    r.samples.push(s);
    if (s.name) r.texts.push({ kind: 'sample name', index: i + 1, text: s.name });
    if (s.filename) r.texts.push({ kind: 'sample filename', index: i + 1, text: s.filename });
  }
  for (let i = 0; i < patNum; i++) {
    const p = u16le(b, patPtr + i * 2) * 16;
    if (p && p + 2 <= b.length) end = Math.max(end, p + u16le(b, p));
  }
  return finish(r, b, Math.min(end, b.length));
}

function parseIt(b) {
  const r = { ok: true, format: 'IT', title: cstr(b, 4, 26), texts: [], samples: [], instruments: [], orders: [], warnings: [] };
  r.texts.push({ kind: 'title', index: 0, text: r.title });
  const ordNum = u16le(b, 0x20), insNum = u16le(b, 0x22), smpNum = u16le(b, 0x24), patNum = u16le(b, 0x26);
  r.patternCount = patNum;
  r.createdWith = u16le(b, 0x28).toString(16);
  r.channels = 0;
  for (let c = 0; c < 64; c++) if (b[0x40 + c] < 128) r.channels++;
  const special = u16le(b, 0x2e);
  r.orders = Array.from(b.subarray(0xc0, 0xc0 + ordNum)).filter((o) => o !== 255);
  let end = 0xc0 + ordNum + 4 * (insNum + smpNum + patNum);
  if (special & 1) {
    const ml = u16le(b, 0x36), mo = u32le(b, 0x38);
    if (mo && mo + ml <= b.length) { r.message = str(b, mo, mo + ml).replace(/\0[\s\S]*$/, '').replace(/\r/g, '\n'); r.texts.push({ kind: 'song message', index: 0, text: r.message }); end = Math.max(end, mo + ml); }
    else r.warnings.push('song message flag set but offset / length out of range');
  }
  const io = 0xc0 + ordNum;
  for (let i = 0; i < insNum; i++) {
    const p = u32le(b, io + i * 4);
    if (!p || p + 0x3a > b.length) continue;
    const ins = { index: i + 1, filename: cstr(b, p + 4, 12), name: cstr(b, p + 0x20, 26), magic: str(b, p, p + 4) };
    r.instruments.push(ins);
    if (ins.name) r.texts.push({ kind: 'instrument name', index: i + 1, text: ins.name });
    if (ins.filename) r.texts.push({ kind: 'instrument filename', index: i + 1, text: ins.filename });
    end = Math.max(end, p + 554);
  }
  const so = io + insNum * 4;
  for (let i = 0; i < smpNum; i++) {
    const p = u32le(b, so + i * 4);
    if (!p || p + 0x50 > b.length) continue;
    const flags = b[p + 0x12];
    const s = { index: i + 1, filename: cstr(b, p + 4, 12), name: cstr(b, p + 0x14, 26), length: u32le(b, p + 0x30), dataOffset: u32le(b, p + 0x48), flags };
    r.samples.push(s);
    if (s.name) r.texts.push({ kind: 'sample name', index: i + 1, text: s.name });
    if (s.filename) r.texts.push({ kind: 'sample filename', index: i + 1, text: s.filename });
    end = Math.max(end, p + 0x50);
    if (s.dataOffset && !(flags & 8)) end = Math.max(end, s.dataOffset + s.length * ((flags & 2) ? 2 : 1) * ((flags & 4) ? 2 : 1));
  }
  const po = so + smpNum * 4;
  for (let i = 0; i < patNum; i++) {
    const p = u32le(b, po + i * 4);
    if (p && p + 8 <= b.length) end = Math.max(end, p + 8 + u16le(b, p));
  }
  // compressed samples have unknown length: do not report a trailing region past them
  const compressed = r.samples.some((s) => s.flags & 8);
  finish(r, b, compressed ? null : Math.min(end, b.length));
  if (compressed) r.warnings.push('compressed samples present: trailing-data check skipped');
  return r;
}

// ===========================================================================
// DeepSound
// ===========================================================================
/**
 * Scan WAV bytes for a DeepSound header ("DSCF" encoded as nibbles in every
 * other byte, the layout read by the public hash-extraction script). Returns
 * { found, offset, mode, encrypted, sha1, hashLine, header } or { found: false }.
 * Only the header is understood; payload decryption / layout is not implemented.
 */
export function deepSoundScan(bytes, name = 'carrier.wav') {
  const b = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  const magic = [0x4, 0x4, 0x5, 0x3, 0x4, 0x3, 0x4, 0x6]; // 'D' 'S' 'C' 'F' nibbles
  const hdrsz = 104;
  for (let i = 0; i + hdrsz <= b.length; i++) {
    let ok = true;
    for (let k = 0; k < 8; k++) if ((b[i + 2 * k] & 15) !== magic[k]) { ok = false; break; }
    if (!ok) continue;
    const hdr = new Uint8Array(hdrsz / 4);
    for (let k = 0, o = i; k < hdr.length; k++, o += 4) hdr[k] = ((b[o] & 15) << 4) | (b[o + 2] & 15);
    const mode = hdr[4], enc = hdr[5];
    const modes = { 2: 'low', 4: 'normal', 8: 'high' };
    if (!modes[mode] || (enc !== 0 && enc !== 1)) continue; // chance nibble match: header fields invalid
    const sha1 = Array.from(hdr.subarray(6, 26), (v) => v.toString(16).padStart(2, '0')).join('');
    return { found: true, offset: i, mode, modeName: modes[mode] || `unexpected (${mode})`, encrypted: enc, sha1: enc === 1 ? sha1 : null, hashLine: enc === 1 && modes[mode] ? `${name}:$dynamic_1529$${sha1}` : null, header: hdr };
  }
  return { found: false };
}

// ===========================================================================
// MP3 side information
// ===========================================================================
class BitReader {
  constructor(b, off) { this.b = b; this.pos = off * 8; }
  read(n) { let v = 0; for (let i = 0; i < n; i++) { const byte = this.b[this.pos >> 3]; v = (v << 1) | (((byte === undefined ? 0 : byte) >> (7 - (this.pos & 7))) & 1); this.pos++; } return v >>> 0; }
}

/**
 * Parse Layer III side information for every frame. Returns { frames: [{ offset,
 * version, channels, mainDataBegin, privateBits, granules: [{ gr, ch,
 * part23, bigValues, globalGain, scalefacCompress, blockType, ... }] }],
 * reservoir: { checked, violations }, warnings }.
 */
export function mp3SideInfo(bytes) {
  const b = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  const st = mp3Structure(b);
  const frames = [];
  const warnings = [];
  for (const off of st.frameOffsets || []) {
    const h = mpegHeader(b, off);
    if (!h || h.layer !== 3) continue;
    const mono = h.channelMode === 3;
    const nch = mono ? 1 : 2;
    const crc = !!h.protectedCrc;
    const siOff = off + 4 + (crc ? 2 : 0);
    const r = new BitReader(b, siOff);
    const f = { offset: off, version: h.version, channels: nch, length: h.length, sideInfoOffset: siOff, granules: [] };
    const lsf = h.version !== 1;
    f.mainDataBegin = r.read(lsf ? 8 : 9);
    f.privateBits = r.read(lsf ? (mono ? 1 : 2) : (mono ? 5 : 3));
    const scfsi = [];
    if (!lsf) for (let c = 0; c < nch; c++) scfsi.push(r.read(4));
    f.scfsi = scfsi;
    const ngr = lsf ? 1 : 2;
    for (let gr = 0; gr < ngr; gr++) {
      for (let ch = 0; ch < nch; ch++) {
        const g = { gr, ch };
        g.part23 = r.read(12); g.bigValues = r.read(9); g.globalGain = r.read(8); g.scalefacCompress = r.read(lsf ? 9 : 4);
        g.windowSwitching = r.read(1);
        if (g.windowSwitching) { g.blockType = r.read(2); g.mixedBlock = r.read(1); g.tableSelect = [r.read(5), r.read(5)]; g.subblockGain = [r.read(3), r.read(3), r.read(3)]; }
        else { g.blockType = 0; g.tableSelect = [r.read(5), r.read(5), r.read(5)]; g.region0 = r.read(4); g.region1 = r.read(3); }
        if (!lsf) g.preflag = r.read(1);
        g.scalefacScale = r.read(1); g.count1Table = r.read(1);
        f.granules.push(g);
      }
    }
    f.sideInfoBytes = (r.pos >> 3) - siOff;
    frames.push(f);
  }
  // bit reservoir consistency: each frame's main data must start inside the
  // already transmitted main-data stream and not overlap the previous frame's
  let stream = 0, prevEnd = 0, violations = 0, checked = 0;
  for (const f of frames) {
    const payloadStart = f.sideInfoOffset + f.sideInfoBytes;
    const payload = f.offset + f.length - payloadStart;
    const start = stream - f.mainDataBegin;
    const bits = f.granules.reduce((a, g) => a + g.part23, 0);
    if (checked > 0 && (start < prevEnd - 0 || start < 0)) violations++;
    checked++;
    prevEnd = start + Math.ceil(bits / 8);
    stream += Math.max(0, payload);
    if (prevEnd > stream) violations++;
  }
  if (!frames.length) warnings.push('no MPEG Layer III frames found');
  return { frames, reservoir: { checked, violations }, warnings, structure: st };
}

/**
 * Bit streams from side info / headers. field: 'part23-parity' (all granules
 * and channels in order, the MP3 parity-stego channel), 'part23-parity-ch0',
 * 'globalgain-lsb', 'private-side' (side-info private bits), 'header-private',
 * 'header-copyright', 'header-original', 'header-padding'.
 */
export function mp3BitStream(bytes, si, field = 'part23-parity') {
  const b = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  const bits = [];
  for (const f of si.frames) {
    if (field.startsWith('header-')) {
      const o = f.offset;
      bits.push(field === 'header-padding' ? (b[o + 2] >> 1) & 1 : field === 'header-copyright' ? (b[o + 3] >> 3) & 1 : field === 'header-original' ? (b[o + 3] >> 2) & 1 : b[o + 2] & 1);
    } else if (field === 'private-side') {
      const n = f.version === 1 ? (f.channels === 1 ? 5 : 3) : (f.channels === 1 ? 1 : 2);
      for (let k = n - 1; k >= 0; k--) bits.push((f.privateBits >> k) & 1);
    } else {
      for (const g of f.granules) {
        if (field === 'part23-parity-ch0' && g.ch !== 0) continue;
        bits.push(field === 'globalgain-lsb' ? g.globalGain & 1 : g.part23 & 1);
      }
    }
  }
  return Uint8Array.from(bits);
}
