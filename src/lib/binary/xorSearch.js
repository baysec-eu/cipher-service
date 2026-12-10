/**
 * Encoded-content search: brute-forces simple byte transforms that malware
 * uses to hide embedded executables and strings.
 *
 *  - single-byte XOR (keys 1-255), ADD (encoded = plain + key, keys 1-255) and
 *    ROL (encoded = rotate-left(plain, key), keys 1-7; any key 1-255 is
 *    equivalent to key mod 8) for: PE (MZ + valid PE signature at e_lfanew or
 *    DOS stub text), ELF and Mach-O headers with sane following fields, and the
 *    plaintexts "http://", "https://" and "This program"
 *  - repeating multi-byte XOR keys (lengths 2-16) recovered from the known
 *    DOS stub plaintext of a PE file
 *  - Base64 (ASCII and UTF-16LE) encoded executables, reversed executables and
 *    hex-encoded executables
 *
 * Every hit reports offset, method, key, a decoded preview, the estimated
 * payload length, and decodePayload() returns the decoded bytes.
 */

import { toBytes, hex, bytesToHex } from './binUtils.js';

const STUBS = [
  { text: 'This program cannot be run in DOS mode.', at: 0x4e },
  { text: 'This program must be run under Win32', at: 0x50 }
];
const asc = (s) => Uint8Array.from(s, (c) => c.charCodeAt(0));

// ---------------------------------------------------------------------------
// single-byte transforms
// ---------------------------------------------------------------------------
const rol8 = (v, n) => ((v << n) | (v >> (8 - n))) & 0xff;
const ror8 = (v, n) => ((v >> n) | (v << (8 - n))) & 0xff;
const DECODERS = {
  xor: (c, k) => c ^ k,
  add: (c, k) => (c - k) & 0xff,
  rol: (c, k) => ror8(c, k)
};
const methodLabel = { xor: 'XOR', add: 'ADD', rol: 'ROL' };
// key k for which encode(p) == c (0 = none / identity)
const ROL_KEY = new Uint8Array(65536);
for (let p = 0; p < 256; p++) for (let k = 7; k >= 1; k--) ROL_KEY[(p << 8) | rol8(p, k)] = k;
function keyFor(method, p, c) {
  if (method === 'xor') return c ^ p;
  if (method === 'add') return (c - p) & 0xff;
  return ROL_KEY[(p << 8) | c];
}

// A decoded view of the file: at(o) gives decoded byte at payload offset o (or -1)
function viewFor(bytes, hit) {
  const n = bytes.length;
  switch (hit.method) {
    case 'xor': case 'add': case 'rol': {
      const d = DECODERS[hit.method];
      return { len: n - hit.offset, at: (o) => (hit.offset + o < n && o >= 0 ? d(bytes[hit.offset + o], hit.key) : -1) };
    }
    case 'xor-multibyte': {
      const key = hit.keyBytes;
      return { len: n - hit.offset, at: (o) => (hit.offset + o < n && o >= 0 ? bytes[hit.offset + o] ^ key[o % key.length] : -1) };
    }
    case 'reversed':
      // payload offset 0 is at hit.offset, later bytes go backwards in the file
      return { len: hit.offset + 1, at: (o) => (o >= 0 && hit.offset - o >= 0 ? bytes[hit.offset - o] : -1) };
    default: {
      const dec = hit._decoded;
      return { len: dec ? dec.length : 0, at: (o) => (dec && o >= 0 && o < dec.length ? dec[o] : -1) };
    }
  }
}
function u16v(v, o) { const a = v.at(o), b = v.at(o + 1); return a < 0 || b < 0 ? -1 : a | (b << 8); }
function u32v(v, o, le = true) {
  const b = [v.at(o), v.at(o + 1), v.at(o + 2), v.at(o + 3)];
  if (b.some((x) => x < 0)) return -1;
  return le ? (b[0] | (b[1] << 8) | (b[2] << 16) | (b[3] << 24)) >>> 0 : ((b[0] << 24) | (b[1] << 16) | (b[2] << 8) | b[3]) >>> 0;
}
function matchText(v, o, text) {
  for (let i = 0; i < text.length; i++) if (v.at(o + i) !== text.charCodeAt(i)) return false;
  return true;
}

/** Validate an executable header in a decoded view; returns { kind, detail, extent } or null. */
function validateExe(v) {
  const b0 = v.at(0), b1 = v.at(1);
  if (b0 === 0x4d && b1 === 0x5a) {
    const lfanew = u32v(v, 0x3c);
    let stub = null;
    for (const s of STUBS) if (matchText(v, s.at, s.text)) stub = s.text;
    if (lfanew >= 0x40 && lfanew < 0x10000 && u32v(v, lfanew) === 0x00004550) {
      return { kind: 'PE', detail: `MZ header, PE signature at e_lfanew 0x${lfanew.toString(16)}${stub ? ', DOS stub text present' : ''}`, extent: peExtent(v, lfanew) };
    }
    if (stub) return { kind: 'PE (header only)', detail: 'MZ header and DOS stub text, PE signature not confirmed', extent: null };
    return null;
  }
  if (b0 === 0x7f && b1 === 0x45 && v.at(2) === 0x4c && v.at(3) === 0x46) {
    const cls = v.at(4), data = v.at(5), ver = v.at(6);
    if ((cls === 1 || cls === 2) && (data === 1 || data === 2) && ver === 1) {
      const le = data === 1;
      const et = le ? u16v(v, 16) : ((v.at(16) << 8) | v.at(17));
      const ev = u32v(v, 20, le);
      if (et >= 1 && et <= 4 && ev === 1) return { kind: 'ELF', detail: `ELF ${cls === 2 ? '64' : '32'}-bit ${le ? 'little' : 'big'}-endian, e_type ${et}`, extent: null };
    }
    return null;
  }
  const mBE = u32v(v, 0, false);
  if ([0xfeedface, 0xfeedfacf, 0xcefaedfe, 0xcffaedfe].includes(mBE)) {
    const le = mBE === 0xcefaedfe || mBE === 0xcffaedfe;
    const cpu = u32v(v, 4, le), ft = u32v(v, 12, le), ncmds = u32v(v, 16, le), sz = u32v(v, 20, le);
    const cpus = [7, 0x01000007, 12, 0x0100000c, 18, 0x01000012, 0x0200000c];
    if (cpus.includes(cpu) && ft >= 1 && ft <= 12 && ncmds >= 1 && ncmds <= 1024 && sz > 0 && sz < 0x200000) {
      return { kind: 'Mach-O', detail: `Mach-O ${(mBE & 1) ? '64' : '32'}-bit, cputype 0x${cpu.toString(16)}, filetype ${ft}, ${ncmds} load commands`, extent: null };
    }
  }
  return null;
}

// size of a PE image on disk from its headers (headers + furthest section raw data)
function peExtent(v, lfanew) {
  const nsec = u16v(v, lfanew + 6);
  const optSize = u16v(v, lfanew + 20);
  if (nsec < 0 || optSize < 0 || nsec > 96) return null;
  const sizeOfHeaders = u32v(v, lfanew + 24 + 60);
  let end = sizeOfHeaders > 0 && sizeOfHeaders < 0x100000 ? sizeOfHeaders : 0;
  const st = lfanew + 24 + optSize;
  for (let i = 0; i < nsec; i++) {
    const rs = u32v(v, st + i * 40 + 16), rp = u32v(v, st + i * 40 + 20);
    if (rs < 0 || rp < 0) return null;
    if (rs > 0 && rp + rs > end && rp + rs < 0x40000000) end = rp + rs;
  }
  return end > 0 ? end : null;
}

function previewOf(v, maxLen = 64) {
  let s = '';
  const raw = [];
  for (let i = 0; i < maxLen; i++) {
    const c = v.at(i);
    if (c < 0) break;
    raw.push(c);
    s += c >= 0x20 && c < 0x7f ? String.fromCharCode(c) : '.';
  }
  return { text: s, hex: bytesToHex(Uint8Array.from(raw)) };
}
function printableRun(v, max = 400) {
  let s = '';
  for (let i = 0; i < max; i++) {
    const c = v.at(i);
    if (c < 0x20 || c >= 0x7f) break;
    s += String.fromCharCode(c);
  }
  return s;
}

// ---------------------------------------------------------------------------
// single-byte search
// ---------------------------------------------------------------------------
const TEXT_PROBES = ['http://', 'https://', 'This program'].map((t) => ({ text: t, b: asc(t) }));
const EXE_PROBES = [asc('MZ'), Uint8Array.from([0x7f, 0x45, 0x4c, 0x46]), Uint8Array.from([0xcf, 0xfa, 0xed, 0xfe]), Uint8Array.from([0xce, 0xfa, 0xed, 0xfe]), Uint8Array.from([0xfe, 0xed, 0xfa, 0xcf]), Uint8Array.from([0xfe, 0xed, 0xfa, 0xce])];

// Progress: `tick(units)` reports work done in the current phase; checked every 1 MiB of scanning.
const NOOP_TICK = () => {};

function singleByteSearch(bytes, hits, warnings, tick = NOOP_TICK) {
  const n = bytes.length;
  let pass = 0;
  for (const method of ['xor', 'add', 'rol']) {
    const dec = DECODERS[method];
    for (let i = 0; i + 2 <= n; i++) {
      if ((i & 0xfffff) === 0) tick(pass * n + i);
      const c0 = bytes[i];
      // executables
      for (const probe of EXE_PROBES) {
        if (i + probe.length > n) continue;
        const k = keyFor(method, probe[0], c0);
        if (k === 0) continue;
        let ok = true;
        for (let j = 1; j < probe.length; j++) if (dec(bytes[i + j], k) !== probe[j]) { ok = false; break; }
        if (!ok) continue;
        const hit = { offset: i, method, key: k };
        const v = viewFor(bytes, hit);
        const val = validateExe(v);
        if (!val) continue;
        hits.push(finishHit(bytes, hit, v, val));
      }
      // plaintext probes
      for (const probe of TEXT_PROBES) {
        if (i + probe.b.length > n) continue;
        const k = keyFor(method, probe.b[0], c0);
        if (k === 0) continue;
        let ok = true;
        for (let j = 1; j < probe.b.length; j++) if (dec(bytes[i + j], k) !== probe.b[j]) { ok = false; break; }
        if (!ok) continue;
        const hit = { offset: i, method, key: k };
        const v = viewFor(bytes, hit);
        const s = printableRun(v);
        hits.push({ ...hit, kind: probe.text === 'This program' ? 'DOS stub text' : 'URL', keyDisplay: keyDisplay(hit), detail: 'decoded text: ' + s, preview: s, previewHex: previewOf(v, 32).hex, length: s.length });
      }
    }
    pass++;
  }
  return warnings;
}

function keyDisplay(hit) {
  if (hit.method === 'xor-multibyte') return '0x' + bytesToHex(hit.keyBytes) + ` (${hit.keyBytes.length} bytes)`;
  if (typeof hit.key === 'number') return '0x' + hit.key.toString(16).padStart(2, '0');
  return hit.key == null ? '-' : String(hit.key);
}

function finishHit(bytes, hit, v, val) {
  const p = previewOf(v, 64);
  const length = val.extent && val.extent <= v.len ? val.extent : v.len;
  return { ...hit, kind: val.kind, detail: val.detail, keyDisplay: keyDisplay(hit), preview: p.text, previewHex: p.hex, length, lengthExact: !!(val.extent && val.extent <= v.len) };
}

// ---------------------------------------------------------------------------
// multi-byte XOR from the known DOS stub plaintext
// ---------------------------------------------------------------------------
function multiByteSearch(bytes, hits, tick = NOOP_TICK) {
  const n = bytes.length;
  const found = new Set();
  let pass = 0;
  for (const stub of STUBS) {
    const S = asc(stub.text);
    const T = S.length;
    for (let L = 2; L <= 16; L++, pass++) {
      const lim = T - L;
      for (let q = 0; q + T <= n; q++) {
        if ((q & 0xfffff) === 0) tick(pass * n + q);
        let ok = true;
        for (let i = 0; i < lim; i++) {
          if ((bytes[q + i] ^ S[i]) !== (bytes[q + i + L] ^ S[i + L])) { ok = false; break; }
        }
        if (!ok) continue;
        const s = q - stub.at;
        if (s < 0 || found.has(s)) continue;
        // keystream bytes and the key aligned to the payload start
        const key = new Uint8Array(L);
        for (let i = 0; i < L; i++) key[(stub.at + i) % L] = bytes[q + i] ^ S[i];
        // single-byte keys (and the plain file) are reported by the single-byte search
        if (key.every((x) => x === key[0])) continue;
        // reduce to the smallest period
        let keyBytes = key;
        for (let p = 1; p < L; p++) {
          if (L % p) continue;
          let per = true;
          for (let i = p; i < L; i++) if (key[i] !== key[i - p]) { per = false; break; }
          if (per) { keyBytes = key.slice(0, p); break; }
        }
        const hit = { offset: s, method: 'xor-multibyte', keyBytes, key: '0x' + bytesToHex(keyBytes) };
        const v = viewFor(bytes, hit);
        const val = validateExe(v);
        if (!val) continue;
        found.add(s);
        hits.push(finishHit(bytes, hit, v, val));
      }
    }
  }
}

// ---------------------------------------------------------------------------
// Base64 / reversed / hex encodings
// ---------------------------------------------------------------------------
const B64 = new Int16Array(256).fill(-1);
'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/'.split('').forEach((c, i) => { B64[c.charCodeAt(0)] = i; });
B64['-'.charCodeAt(0)] = 62; B64['_'.charCodeAt(0)] = 63;
function b64decodeChars(chars) {
  const out = [];
  let acc = 0, bits = 0;
  for (const c of chars) {
    const v = B64[c];
    if (v < 0) continue;
    acc = (acc << 6) | v; bits += 6;
    if (bits >= 8) { bits -= 8; out.push((acc >> bits) & 0xff); }
    acc &= (1 << bits) - 1;
  }
  return Uint8Array.from(out);
}
// executable magics as they appear at the start of a Base64 stream
const B64_STARTS = ['TV', 'f0VM', 'z/rt/', 'zvrt/', '/u36z'];

function base64Search(bytes, hits, tick = NOOP_TICK) {
  const n = bytes.length;
  for (const wide of [false, true]) {
    tick(wide ? n : 0);
    const step = wide ? 2 : 1;
    const isB64 = (i) => i + (wide ? 1 : 0) < n && (!wide || bytes[i + 1] === 0) && (B64[bytes[i]] >= 0 || bytes[i] === 0x3d || bytes[i] === 0x0d || bytes[i] === 0x0a);
    let i = 0;
    while (i < n) {
      if (!isB64(i)) { i += 1; continue; }
      const chars = [];
      const pos = [];
      while (i < n && isB64(i)) { if (B64[bytes[i]] >= 0) { chars.push(bytes[i]); pos.push(i); } i += step; }
      if (chars.length < 64) continue;
      const str = String.fromCharCode.apply(null, chars.slice(0, Math.min(chars.length, 1 << 20)));
      for (const pfx of B64_STARTS) {
        let from = 0;
        for (;;) {
          const k = str.indexOf(pfx, from);
          if (k < 0) break;
          from = k + 1;
          // validate on a prefix first so long Base64 blobs are not decoded repeatedly
          const pre = b64decodeChars(chars.slice(k, k + 4096));
          if (!validateExe(viewFor(bytes, { method: 'base64', _decoded: pre }))) continue;
          const dec = b64decodeChars(chars.slice(k));
          const hit = { offset: pos[k], method: wide ? 'base64-utf16le' : 'base64', key: null, _decoded: dec, encodedLength: (pos[pos.length - 1] - pos[k]) + step };
          const v = viewFor(bytes, hit);
          const val = validateExe(v);
          if (!val) continue;
          hits.push(finishHit(bytes, hit, v, val));
        }
      }
    }
  }
}

function reversedSearch(bytes, hits, tick = NOOP_TICK) {
  const n = bytes.length;
  let pass = 0;
  for (const stub of STUBS) {
    const R = asc(stub.text.split('').reverse().join(''));
    pass++;
    for (let r = 0; r + R.length <= n; r++) {
      if ((r & 0xfffff) === 0) tick((pass - 1) * n + r);
      let ok = true;
      for (let j = 0; j < R.length; j++) if (bytes[r + j] !== R[j]) { ok = false; break; }
      if (!ok) continue;
      const E = r + R.length - 1 + stub.at;
      if (E >= n || bytes[E] !== 0x4d || bytes[E - 1] !== 0x5a) continue;
      const hit = { offset: E, method: 'reversed', key: null };
      const v = viewFor(bytes, hit);
      const val = validateExe(v);
      if (!val) continue;
      hits.push(finishHit(bytes, hit, v, val));
    }
  }
}

const HEXV = new Int8Array(256).fill(-1);
'0123456789abcdef'.split('').forEach((c, i) => { HEXV[c.charCodeAt(0)] = i; HEXV[c.toUpperCase().charCodeAt(0)] = i; });
function hexSearch(bytes, hits) {
  const n = bytes.length;
  const probes = ['4d5a', '7f454c46', 'cffaedfe', 'cefaedfe', 'feedfacf', 'feedface'];
  for (let i = 0; i + 8 <= n; i++) {
    if (HEXV[bytes[i]] < 0) continue;
    // only at the start of a probe
    let hitProbe = null;
    for (const p of probes) {
      let ok = true;
      for (let j = 0; j < p.length; j++) { const c = bytes[i + j]; if (c !== p.charCodeAt(j) && c !== p.toUpperCase().charCodeAt(j)) { ok = false; break; } }
      if (ok) { hitProbe = p; break; }
    }
    if (!hitProbe) continue;
    let e = i;
    while (e + 1 < n && HEXV[bytes[e]] >= 0 && HEXV[bytes[e + 1]] >= 0) e += 2;
    if (e - i < 128) continue;
    const dec = new Uint8Array((e - i) >> 1);
    for (let k = 0; k < dec.length; k++) dec[k] = (HEXV[bytes[i + 2 * k]] << 4) | HEXV[bytes[i + 2 * k + 1]];
    const hit = { offset: i, method: 'hex', key: null, _decoded: dec, encodedLength: e - i };
    const v = viewFor(bytes, hit);
    const val = validateExe(v);
    if (!val) continue;
    hits.push(finishHit(bytes, hit, v, val));
    i = e - 1;
  }
}

/**
 * Search for encoded executables and strings.
 * @returns {{ hits: [{offset, method, key, keyDisplay, kind, detail, preview, previewHex, length, lengthExact?}], warnings: string[] }}
 */
export function searchEncoded(bytes, { multiByte = true, onProgress = null } = {}) {
  const warnings = [];
  const hits = [];
  // Phases: [label, passes over the input, relative cost (measured), run]. onProgress({ phase, fraction }) at most every 200 ms.
  const phases = [
    ['single-byte XOR / ADD / ROL', 3, 8.8, (t) => singleByteSearch(bytes, hits, warnings, t)],
    ...(multiByte ? [['multi-byte XOR', STUBS.length * 15, 5.8, (t) => multiByteSearch(bytes, hits, t)]] : []),
    ['Base64', 2, 1.0, (t) => base64Search(bytes, hits, t)],
    ['reversed bytes', STUBS.length, 0.3, (t) => reversedSearch(bytes, hits, t)],
    ['hex text', 1, 0.5, () => hexSearch(bytes, hits)],
  ];
  const n = Math.max(1, bytes.length);
  const total = phases.reduce((a, p) => a + p[2], 0);
  let before = 0;
  let last = 0;
  for (const [phase, passes, cost, run] of phases) {
    const base = before;
    const tick = onProgress ? (units) => {
      const now = Date.now();
      if (now - last < 200) return;
      last = now;
      onProgress({ phase, fraction: Math.min(1, (base + cost * Math.min(1, units / (passes * n))) / total) });
    } : NOOP_TICK;
    if (onProgress) { last = 0; tick(0); }
    run(tick);
    before += cost;
  }
  if (onProgress) onProgress({ phase: 'done', fraction: 1 });
  // ADD 0x80 == XOR 0x80; identical decodings at one offset are reported once (XOR preferred)
  const seen = new Set();
  const out = [];
  for (const h of hits) {
    const k = h.offset + '|' + h.kind + '|' + h.previewHex;
    if (seen.has(k)) continue;
    seen.add(k);
    out.push(h);
  }
  // DOS stub text inside an already found encoded PE is part of that hit
  const exes = out.filter((h) => h.kind.startsWith('PE') && h.method !== 'base64' && h.method !== 'base64-utf16le' && h.method !== 'hex');
  const final = out.filter((h) => !(h.kind === 'DOS stub text' && exes.some((e) => e.method === h.method && e.key === h.key && h.offset > e.offset && h.offset < e.offset + 0x200)));
  final.sort((a, b) => a.offset - b.offset);
  return { hits: final.map(({ _decoded, ...rest }) => rest), warnings, _raw: final };
}

/** Return the decoded bytes for a hit returned by searchEncoded (uses hit.length). */
export function decodePayload(bytes, hit) {
  let h = hit;
  if ((hit.method === 'base64' || hit.method === 'base64-utf16le' || hit.method === 'hex') && !hit._decoded) {
    // re-decode from the file
    const n = bytes.length;
    if (hit.method === 'hex') {
      let e = hit.offset;
      while (e + 1 < n && HEXV[bytes[e]] >= 0 && HEXV[bytes[e + 1]] >= 0) e += 2;
      const dec = new Uint8Array((e - hit.offset) >> 1);
      for (let k = 0; k < dec.length; k++) dec[k] = (HEXV[bytes[hit.offset + 2 * k]] << 4) | HEXV[bytes[hit.offset + 2 * k + 1]];
      h = { ...hit, _decoded: dec };
    } else {
      const wide = hit.method === 'base64-utf16le';
      const chars = [];
      for (let i = hit.offset; i < n; i += wide ? 2 : 1) {
        const c = bytes[i];
        if (wide && bytes[i + 1] !== 0) break;
        if (B64[c] >= 0) chars.push(c); else if (c !== 0x0d && c !== 0x0a && c !== 0x3d) break;
      }
      h = { ...hit, _decoded: b64decodeChars(chars) };
    }
  }
  const v = viewFor(bytes, h);
  const len = Math.max(0, Math.min(h.length == null ? v.len : h.length, v.len));
  const out = new Uint8Array(len);
  for (let i = 0; i < len; i++) { const c = v.at(i); if (c < 0) return out.subarray(0, i); out[i] = c; }
  return out;
}

const METHOD_NAMES = {
  xor: 'single-byte XOR', add: 'single-byte ADD (encoded = plain + key)', rol: 'single-byte ROL (encoded = rotl(plain, key))',
  'xor-multibyte': 'repeating multi-byte XOR', base64: 'Base64', 'base64-utf16le': 'Base64 (UTF-16LE text)', reversed: 'reversed byte order', hex: 'hex text'
};

export function xorSearchReport(input) {
  let bytes;
  try { bytes = toBytes(input); } catch (e) { return 'Error: could not decode input bytes: ' + e.message; }
  if (!bytes.length) return 'Error: no input bytes supplied.';
  let r;
  try { r = searchEncoded(bytes); } catch (e) { return 'Error: encoded content search failed: ' + e.message; }
  const L = ['Encoded Content Search (XOR / ADD / ROL / Base64 / reversed / hex)', '='.repeat(60)];
  L.push(`Input:  ${bytes.length} bytes`);
  const exe = r.hits.filter((h) => h.kind !== 'URL' && h.kind !== 'DOS stub text');
  const txt = r.hits.filter((h) => h.kind === 'URL' || h.kind === 'DOS stub text');
  L.push(`Hits:   ${exe.length} embedded executable(s), ${txt.length} encoded string(s)`);
  L.push('');
  L.push('Embedded executables');
  L.push('-'.repeat(60));
  if (!exe.length) L.push('  none');
  for (const h of exe) {
    L.push(`  ${hex(h.offset, 8)}  ${h.kind} via ${METHOD_NAMES[h.method]}${h.key != null ? ', key ' + h.keyDisplay : ''}`);
    L.push(`              ${h.detail}`);
    L.push(`              payload length ${h.length} bytes${h.lengthExact ? ' (from PE headers)' : ' (to end of data)'}${h.encodedLength ? ', encoded text ' + h.encodedLength + ' bytes' : ''}`);
    L.push(`              decoded: ${h.preview}`);
  }
  L.push('');
  L.push('Encoded strings');
  L.push('-'.repeat(60));
  if (!txt.length) L.push('  none');
  for (const h of txt) L.push(`  ${hex(h.offset, 8)}  ${METHOD_NAMES[h.method]} key ${h.keyDisplay}: ${h.preview}`);
  if (r.warnings.length) { L.push(''); for (const w of r.warnings) L.push('Warning: ' + w); }
  return L.join('\n');
}

export const OPS = [
  { id: 'xor_search', name: 'XOR / Encoded Executable Search', category: 'binary_analysis', func: xorSearchReport, params: [] }
];
