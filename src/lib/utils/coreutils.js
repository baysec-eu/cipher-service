import { trimEndWhitespace } from '../util/trimEnd.js';
// Coreutils-style text processing suite.
// Full sort/uniq plus comm, column, shuf, seq, fmt, pr, tsort, split, csplit,
// od, basename, dirname, numfmt (to/from human), factor, sort+uniq.
// Everything is deterministic (shuf/sort-random take an optional seed) and
// every function RETURNS A STRING so it renders in the linear recipe textarea.

// ---- small helpers ----------------------------------------------------------

// Robust boolean coercion: the recipe UI renders boolean params as text/select
// so a value may arrive as a real boolean or the string 'true'/'false'/'1'.
function truthy(v) {
  return v === true || v === 'true' || v === '1' || v === 'yes' || v === 'on';
}

function toInt(v, fallback) {
  if (v === undefined || v === null || v === '') return fallback;
  const n = parseInt(v, 10);
  return Number.isNaN(n) ? fallback : n;
}

function toNum(v, fallback) {
  if (v === undefined || v === null || v === '') return fallback;
  const n = Number(v);
  return Number.isNaN(n) ? fallback : n;
}

// Interpret common escaped delimiters typed into a text box.
function unescapeDelim(d) {
  if (d === undefined || d === null) return d;
  return String(d)
    .replace(/\\t/g, '\t')
    .replace(/\\n/g, '\n')
    .replace(/\\r/g, '\r')
    .replace(/\\0/g, '\0');
}

// Deterministic seeded PRNG (mulberry32).
function mulberry32(seed) {
  let a = (seed >>> 0) || 0;
  return function () {
    a |= 0;
    a = (a + 0x6d2b79f5) | 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

// Fisher-Yates using a provided rng; returns a new array.
function shuffleArray(arr, rng) {
  const a = arr.slice();
  for (let i = a.length - 1; i > 0; i--) {
    const j = Math.floor(rng() * (i + 1));
    [a[i], a[j]] = [a[j], a[i]];
  }
  return a;
}

const MONTHS = {
  jan: 1, feb: 2, mar: 3, apr: 4, may: 5, jun: 6,
  jul: 7, aug: 8, sep: 9, oct: 10, nov: 11, dec: 12,
};

function monthValue(s) {
  const m = String(s).trim().slice(0, 3).toLowerCase();
  return MONTHS[m] || 0; // unknown months sort first, like GNU sort
}

// Natural / version comparison (approximates sort -V).
function versionCompare(a, b) {
  const re = /(\d+|\D+)/g;
  const pa = String(a).match(re) || [];
  const pb = String(b).match(re) || [];
  const len = Math.max(pa.length, pb.length);
  for (let i = 0; i < len; i++) {
    const x = pa[i];
    const y = pb[i];
    if (x === undefined) return -1;
    if (y === undefined) return 1;
    const xn = /^\d+$/.test(x);
    const yn = /^\d+$/.test(y);
    if (xn && yn) {
      const d = parseInt(x, 10) - parseInt(y, 10);
      if (d !== 0) return d < 0 ? -1 : 1;
    } else {
      if (x < y) return -1;
      if (x > y) return 1;
    }
  }
  return 0;
}

// ---- sort (full) ------------------------------------------------------------

/**
 * Full coreutils `sort`.
 * opts: { mode, reverse, unique, ignoreCase, field, fieldSep, stable, seed }
 *   mode: 'lexical' | 'numeric' | 'version' | 'month' | 'random'
 */
export function sortLines(input, opts = {}) {
  if (typeof input !== 'string') input = String(input);
  const delimiter = opts.delimiter === undefined || opts.delimiter === '' ? '\n' : unescapeDelim(opts.delimiter);
  const mode = opts.mode || 'lexical';
  const reverse = truthy(opts.reverse);
  const unique = truthy(opts.unique);
  const ignoreCase = truthy(opts.ignoreCase);
  const stable = truthy(opts.stable);
  const field = toInt(opts.field, 0);
  const fieldSep = opts.fieldSep ? unescapeDelim(opts.fieldSep) : '';
  const seed = toInt(opts.seed, 0);

  let parts = input.split(delimiter);

  // Random mode: seeded shuffle, independent of reverse / key.
  if (mode === 'random') {
    const rng = mulberry32(seed);
    let out = shuffleArray(parts, rng);
    if (unique) {
      const seen = new Set();
      out = out.filter((l) => {
        const k = ignoreCase ? l.toLowerCase() : l;
        if (seen.has(k)) return false;
        seen.add(k);
        return true;
      });
    }
    return out.join(delimiter);
  }

  // Extract the comparison key for a line (honours -k field and separator).
  const keyOf = (line) => {
    let key = line;
    if (field > 0) {
      let fields;
      if (fieldSep) {
        fields = line.split(fieldSep);
      } else {
        // default: leading blanks stripped, split on whitespace runs
        fields = line.replace(/^\s+/, '').split(/\s+/);
      }
      key = fields.slice(field - 1).join(fieldSep || ' ');
    }
    return ignoreCase ? key.toLowerCase() : key;
  };

  const cmpKey = (ka, kb) => {
    if (mode === 'numeric') {
      const na = parseFloat(ka);
      const nb = parseFloat(kb);
      const va = Number.isNaN(na) ? -Infinity : na;
      const vb = Number.isNaN(nb) ? -Infinity : nb;
      if (va < vb) return -1;
      if (va > vb) return 1;
      return 0;
    }
    if (mode === 'version') return versionCompare(ka, kb);
    if (mode === 'month') {
      const d = monthValue(ka) - monthValue(kb);
      return d === 0 ? 0 : d < 0 ? -1 : 1;
    }
    // lexical (byte-ish): compare by code units for determinism
    if (ka < kb) return -1;
    if (ka > kb) return 1;
    return 0;
  };

  // Decorate with original index so we control tie-breaking.
  const decorated = parts.map((line, i) => ({ line, key: keyOf(line), i }));
  decorated.sort((a, b) => {
    let c = cmpKey(a.key, b.key);
    if (c === 0 && !stable) {
      // GNU sort falls back to whole-line comparison unless -s is given
      const la = ignoreCase ? a.line.toLowerCase() : a.line;
      const lb = ignoreCase ? b.line.toLowerCase() : b.line;
      c = la < lb ? -1 : la > lb ? 1 : 0;
    }
    if (c === 0) return a.i - b.i; // keep input order for equal lines
    return reverse ? -c : c;
  });

  let out = decorated.map((d) => d.line);

  if (unique) {
    // -u removes lines with duplicate sort keys, keeping the first.
    const seen = new Set();
    const filtered = [];
    for (const d of decorated) {
      const k = d.key;
      if (seen.has(k)) continue;
      seen.add(k);
      filtered.push(d.line);
    }
    out = filtered;
  }

  return out.join(delimiter);
}

// ---- uniq (full) ------------------------------------------------------------

/**
 * Full coreutils `uniq` (operates on ADJACENT lines).
 * opts: { count, repeated, uniqueOnly, ignoreCase, skipFields, skipChars, presort, delimiter }
 */
export function uniqLines(input, opts = {}) {
  if (typeof input !== 'string') input = String(input);
  const delimiter = opts.delimiter === undefined || opts.delimiter === '' ? '\n' : unescapeDelim(opts.delimiter);
  const count = truthy(opts.count);
  const repeated = truthy(opts.repeated);
  const uniqueOnly = truthy(opts.uniqueOnly);
  const ignoreCase = truthy(opts.ignoreCase);
  const skipFields = toInt(opts.skipFields, 0);
  const skipChars = toInt(opts.skipChars, 0);
  const presort = truthy(opts.presort);

  let lines = input.split(delimiter);
  if (presort) {
    lines = lines.slice().sort((a, b) => {
      const la = ignoreCase ? a.toLowerCase() : a;
      const lb = ignoreCase ? b.toLowerCase() : b;
      return la < lb ? -1 : la > lb ? 1 : 0;
    });
  }

  // Build the comparison key for a line (skip N fields then N chars).
  const keyOf = (line) => {
    let s = line;
    if (skipFields > 0) {
      // skip leading blanks + N whitespace-delimited fields
      let rest = s.replace(/^\s*/, '');
      for (let i = 0; i < skipFields; i++) {
        rest = rest.replace(/^\S+\s*/, '');
      }
      s = rest;
    }
    if (skipChars > 0) s = s.slice(skipChars);
    return ignoreCase ? s.toLowerCase() : s;
  };

  const groups = [];
  for (const line of lines) {
    const k = keyOf(line);
    const last = groups[groups.length - 1];
    if (last && last.key === k) {
      last.count++;
    } else {
      groups.push({ line, key: k, count: 1 });
    }
  }

  let result = groups;
  if (repeated && uniqueOnly) {
    // both -d and -u => nothing (real uniq prints nothing)
    result = [];
  } else if (repeated) {
    result = groups.filter((g) => g.count > 1);
  } else if (uniqueOnly) {
    result = groups.filter((g) => g.count === 1);
  }

  return result
    .map((g) => (count ? `${String(g.count).padStart(7, ' ')} ${g.line}` : g.line))
    .join(delimiter);
}

// Convenience: sort then uniq (the classic `sort | uniq` pipeline).
export function sortUniq(input, opts = {}) {
  const sorted = sortLines(input, { ...opts, unique: false });
  return uniqLines(sorted, { count: opts.count, ignoreCase: opts.ignoreCase, delimiter: opts.delimiter });
}

// ---- comm -------------------------------------------------------------------

/**
 * coreutils `comm` - compare two sorted inputs, 3 columns.
 * input  = file 1 (one line per entry)
 * input2 = file 2
 * Assumes both inputs are sorted (like real comm).
 */
export function comm(input, input2 = '', suppress1, suppress2, suppress3, ignoreCase) {
  if (typeof input !== 'string') input = String(input);
  const a = input === '' ? [] : input.split('\n');
  const b = (input2 || '') === '' ? [] : String(input2).split('\n');
  const s1 = truthy(suppress1);
  const s2 = truthy(suppress2);
  const s3 = truthy(suppress3);
  const ic = truthy(ignoreCase);

  const norm = (x) => (ic ? x.toLowerCase() : x);
  const cmp = (x, y) => {
    const nx = norm(x);
    const ny = norm(y);
    return nx < ny ? -1 : nx > ny ? 1 : 0;
  };

  // Column prefixes depend on which columns are suppressed (GNU behaviour).
  const col1Prefix = '';
  const col2Prefix = s1 ? '' : '\t';
  const col3Prefix = (s1 ? '' : '\t') + (s2 ? '' : '\t');

  const out = [];
  let i = 0;
  let j = 0;
  const emit1 = (line) => { if (!s1) out.push(col1Prefix + line); };
  const emit2 = (line) => { if (!s2) out.push(col2Prefix + line); };
  const emit3 = (line) => { if (!s3) out.push(col3Prefix + line); };

  while (i < a.length && j < b.length) {
    const c = cmp(a[i], b[j]);
    if (c < 0) emit1(a[i++]);
    else if (c > 0) emit2(b[j++]);
    else { emit3(a[i]); i++; j++; }
  }
  while (i < a.length) emit1(a[i++]);
  while (j < b.length) emit2(b[j++]);

  return out.join('\n');
}

// ---- column -t --------------------------------------------------------------

/**
 * coreutils / util-linux `column -t` - create a table from delimited input.
 * Columns are right-padded to the max width and separated by outputSep.
 */
export function column(input, delimiter = '', outputSep = '  ') {
  if (typeof input !== 'string') input = String(input);
  if (input === '') return '';
  const delim = delimiter ? unescapeDelim(delimiter) : '';
  const osep = outputSep === undefined || outputSep === '' ? '  ' : unescapeDelim(outputSep);

  const rows = input.split('\n').map((line) => {
    if (delim) return line.split(delim);
    // default: split on whitespace runs (leading blanks ignored)
    const t = line.replace(/^\s+/, '');
    return t === '' ? [] : t.split(/\s+/);
  });

  const widths = [];
  for (const row of rows) {
    for (let c = 0; c < row.length; c++) {
      widths[c] = Math.max(widths[c] || 0, row[c].length);
    }
  }

  return rows
    .map((row) =>
      row
        .map((cell, c) => (c === row.length - 1 ? cell : cell.padEnd(widths[c], ' ')))
        .join(osep)
        .trimEnd()
    )
    .join('\n');
}

// ---- shuf -------------------------------------------------------------------

/**
 * coreutils `shuf` - random permutation of input lines. Seedable for repeatable
 * output (seed 0 uses a fixed deterministic default so tests are stable).
 */
export function shuf(input, seed, count) {
  if (typeof input !== 'string') input = String(input);
  const s = toInt(seed, 0);
  const n = toInt(count, 0);
  const lines = input === '' ? [] : input.split('\n');
  const rng = mulberry32(s);
  let out = shuffleArray(lines, rng);
  if (n > 0) out = out.slice(0, n);
  return out.join('\n');
}

// ---- seq --------------------------------------------------------------------

/**
 * coreutils `seq` - generate a number sequence. Ignores stdin (input).
 * If `last` is not provided it falls back to a number parsed from the input.
 */
export function seq(input, first, last, step, separator) {
  const f = toNum(first, 1);
  let l = last === undefined || last === '' ? toNum(input, NaN) : toNum(last, NaN);
  if (Number.isNaN(l)) l = 10;
  const st = toNum(step, 1);
  if (st === 0) throw new Error('Step must not be 0');
  // Output guard: refuse sequences that would not fit in memory.
  if (Number.isFinite(f) && Number.isFinite(l) && (l - f) / st + 1 > 10_000_000) {
    throw new Error(`Sequence too long (${Math.floor((l - f) / st + 1)} numbers, limit 10,000,000)`);
  }
  const sep = separator === undefined || separator === '' ? '\n' : unescapeDelim(separator);

  const out = [];
  // Determine decimal places from inputs for formatting.
  const decimals = Math.max(
    (String(f).split('.')[1] || '').length,
    (String(st).split('.')[1] || '').length
  );
  const fmt = (x) => (decimals > 0 ? x.toFixed(decimals) : String(x));

  if (st > 0) {
    for (let x = f; x <= l + 1e-9; x += st) out.push(fmt(x));
  } else {
    for (let x = f; x >= l - 1e-9; x += st) out.push(fmt(x));
  }
  return out.join(sep);
}

// ---- fmt --------------------------------------------------------------------

/**
 * coreutils `fmt` - reflow paragraphs to a target width. Blank lines separate
 * paragraphs; words are packed greedily up to `width` columns.
 */
export function fmt(input, width) {
  if (typeof input !== 'string') input = String(input);
  const w = toInt(width, 75);
  const paragraphs = input.split(/\n[ \t]*\n/);
  return paragraphs
    .map((para) => {
      const words = para.split(/\s+/).filter(Boolean);
      if (words.length === 0) return '';
      const lines = [];
      let line = '';
      for (const word of words) {
        if (line === '') {
          line = word;
        } else if (line.length + 1 + word.length <= w) {
          line += ' ' + word;
        } else {
          lines.push(line);
          line = word;
        }
      }
      if (line) lines.push(line);
      return lines.join('\n');
    })
    .join('\n\n');
}

// ---- pr (subset) ------------------------------------------------------------

/**
 * coreutils `pr` subset - arrange lines into N balanced columns across the page.
 * Columns are padded to fit within the page width.
 */
export function pr(input, columns, width, separator) {
  if (typeof input !== 'string') input = String(input);
  const cols = toInt(columns, 1);
  if (cols < 1) throw new Error(`Columns must be at least 1 (got ${cols})`);
  const pageWidth = toInt(width, 72);
  const sep = separator === undefined ? '' : unescapeDelim(separator);
  const lines = input.split('\n');

  if (cols === 1) return input;

  const perCol = Math.ceil(lines.length / cols);
  const colWidth = sep
    ? 0
    : Math.floor((pageWidth - (cols - 1)) / cols);

  const rows = [];
  for (let r = 0; r < perCol; r++) {
    const cells = [];
    for (let c = 0; c < cols; c++) {
      const idx = c * perCol + r;
      const cell = idx < lines.length ? lines[idx] : '';
      cells.push(sep ? cell : cell.slice(0, colWidth).padEnd(colWidth, ' '));
    }
    rows.push(trimEndWhitespace(cells.join(sep || ' ')));
  }
  return rows.join('\n');
}

// ---- tsort ------------------------------------------------------------------

/**
 * coreutils `tsort` - topological sort of whitespace-separated pairs.
 * Each input token pair "A B" is an edge A -> B. Reports a cycle if present.
 */
export function tsort(input) {
  if (typeof input !== 'string') input = String(input);
  const tokens = input.split(/\s+/).filter(Boolean);
  const nodes = [];
  const nodeSet = new Set();
  const addNode = (n) => { if (!nodeSet.has(n)) { nodeSet.add(n); nodes.push(n); } };
  const adj = new Map();
  const indeg = new Map();

  for (let i = 0; i + 1 < tokens.length; i += 2) {
    const u = tokens[i];
    const v = tokens[i + 1];
    addNode(u);
    addNode(v);
    if (!adj.has(u)) adj.set(u, []);
    if (u !== v) {
      adj.get(u).push(v);
      indeg.set(v, (indeg.get(v) || 0) + 1);
    }
  }
  if (tokens.length % 2 === 1) addNode(tokens[tokens.length - 1]);

  for (const n of nodes) if (!indeg.has(n)) indeg.set(n, 0);

  // Kahn's algorithm, preserving insertion order for determinism.
  const queue = nodes.filter((n) => (indeg.get(n) || 0) === 0);
  const order = [];
  while (queue.length) {
    const n = queue.shift();
    order.push(n);
    for (const m of adj.get(n) || []) {
      indeg.set(m, indeg.get(m) - 1);
      if (indeg.get(m) === 0) queue.push(m);
    }
  }

  if (order.length !== nodes.length) {
    const remaining = nodes.filter((n) => !order.includes(n));
    return `tsort: input contains a loop:\n${order.join('\n')}${order.length ? '\n' : ''}${remaining.join('\n')}`;
  }
  return order.join('\n');
}

// ---- split / csplit ---------------------------------------------------------

/**
 * `split` into fixed-size line chunks. No filesystem: emits labelled sections.
 */
export function splitChunks(input, linesPerChunk, label) {
  if (typeof input !== 'string') input = String(input);
  const n = toInt(linesPerChunk, 1000);
  if (n < 1) throw new Error(`Lines per chunk must be at least 1 (got ${n})`);
  const showLabel = label === undefined ? true : truthy(label);
  const lines = input.split('\n');
  const out = [];
  let part = 0;
  for (let i = 0; i < lines.length; i += n) {
    const chunk = lines.slice(i, i + n).join('\n');
    if (showLabel) {
      out.push(`==> part ${String(part).padStart(2, '0')} <==`);
    }
    out.push(chunk);
    part++;
  }
  return out.join('\n');
}

/**
 * `csplit` - split at lines matching a regex. Emits labelled sections.
 * The matching line starts a new section (like csplit /regex/).
 */
export function csplit(input, pattern, label) {
  if (typeof input !== 'string') input = String(input);
  const showLabel = label === undefined ? true : truthy(label);
  if (!pattern) return input;
  let re;
  try { re = new RegExp(pattern); } catch (e) { return `csplit: invalid pattern: ${e.message}`; }

  const lines = input.split('\n');
  const sections = [];
  let current = [];
  for (const line of lines) {
    if (re.test(line) && current.length) {
      sections.push(current);
      current = [line];
    } else {
      current.push(line);
    }
  }
  if (current.length) sections.push(current);

  const out = [];
  sections.forEach((sec, idx) => {
    if (showLabel) out.push(`==> part ${String(idx).padStart(2, '0')} <==`);
    out.push(sec.join('\n'));
  });
  return out.join('\n');
}

// ---- od (octal / hex / char dump) ------------------------------------------

/**
 * coreutils `od` - dump bytes. format: 'octal' | 'hex' | 'decimal' | 'char'.
 * One-way (analysis).
 */
export function od(input, format) {
  if (typeof input !== 'string') input = String(input);
  const fmt = format || 'octal';
  const bytes = new TextEncoder().encode(input);
  const perLine = 16;
  const CTRL = {
    0: '\\0', 7: '\\a', 8: '\\b', 9: '\\t', 10: '\\n', 11: '\\v', 12: '\\f', 13: '\\r',
  };
  const fmtByte = (bOffset, bs) => {
    const cells = [];
    for (const byte of bs) {
      if (fmt === 'hex') cells.push(byte.toString(16).padStart(2, '0'));
      else if (fmt === 'decimal') cells.push(byte.toString(10).padStart(3, ' '));
      else if (fmt === 'char') {
        if (CTRL[byte] !== undefined) cells.push(CTRL[byte].padStart(3, ' '));
        else if (byte >= 32 && byte < 127) cells.push(String.fromCharCode(byte).padStart(3, ' '));
        else cells.push(byte.toString(8).padStart(3, '0'));
      } else cells.push(byte.toString(8).padStart(3, '0')); // octal
    }
    return cells.join(' ');
  };

  const lines = [];
  for (let i = 0; i < bytes.length; i += perLine) {
    const slice = bytes.slice(i, i + perLine);
    const offset = i.toString(8).padStart(7, '0');
    lines.push(`${offset} ${fmtByte(i, slice)}`);
  }
  lines.push(bytes.length.toString(8).padStart(7, '0'));
  return lines.join('\n');
}

// ---- basename / dirname -----------------------------------------------------

/**
 * coreutils `basename` - strip directory and optional suffix. Processes each
 * input line as a path.
 */
export function basename(input, suffix) {
  if (typeof input !== 'string') input = String(input);
  const suf = suffix || '';
  return input.split('\n').map((p) => {
    if (p === '') return '';
    // strip trailing slashes
    let s = p.replace(/\/+$/, '');
    if (s === '') return '/';
    const idx = s.lastIndexOf('/');
    let base = idx === -1 ? s : s.slice(idx + 1);
    if (suf && base !== suf && base.endsWith(suf)) base = base.slice(0, -suf.length);
    return base;
  }).join('\n');
}

/**
 * coreutils `dirname` - strip the last path component. Processes each line.
 */
export function dirname(input) {
  if (typeof input !== 'string') input = String(input);
  return input.split('\n').map((p) => {
    if (p === '') return '.';
    let s = p.replace(/\/+$/, '');
    if (s === '') return '/';
    const idx = s.lastIndexOf('/');
    if (idx === -1) return '.';
    if (idx === 0) return '/';
    return s.slice(0, idx);
  }).join('\n');
}

// ---- numfmt (humanize bytes, both directions) -------------------------------

const IEC_UNITS = ['', 'K', 'M', 'G', 'T', 'P', 'E', 'Z', 'Y'];

/**
 * `numfmt --to` - humanize a number. mode: 'iec' (1024) | 'si' (1000).
 * Processes each input line (or whitespace token) that is a number.
 */
export function numfmtToHuman(input, mode) {
  if (typeof input !== 'string') input = String(input);
  const base = mode === 'si' ? 1000 : 1024;
  const one = (tok) => {
    const n = Number(tok);
    if (tok === '' || Number.isNaN(n)) return tok;
    const neg = n < 0;
    let v = Math.abs(n);
    let u = 0;
    while (v >= base && u < IEC_UNITS.length - 1) {
      v /= base;
      u++;
    }
    let str;
    if (u === 0) {
      str = String(Math.round(v));
    } else {
      // GNU numfmt: at most 3 significant digits, one decimal if < 10
      str = v < 10 ? v.toFixed(1) : String(Math.round(v));
    }
    const unit = IEC_UNITS[u];
    return (neg ? '-' : '') + str + unit;
  };
  return input.split('\n').map((line) => one(line.trim())).join('\n');
}

/**
 * `numfmt --from` - parse a human-readable size back to a number. Inverse of
 * numfmtToHuman. mode: 'iec' | 'si'.
 */
export function numfmtFromHuman(input, mode) {
  if (typeof input !== 'string') input = String(input);
  const base = mode === 'si' ? 1000 : 1024;
  const one = (tok) => {
    const t = tok.trim();
    if (t === '') return '';
    const m = t.match(/^(-?[\d.]+)\s*([KMGTPEZY])?(i?)B?$/i);
    if (!m) return tok;
    const num = parseFloat(m[1]);
    const unit = (m[2] || '').toUpperCase();
    const idx = IEC_UNITS.indexOf(unit);
    if (idx <= 0) return String(Math.round(num));
    return String(Math.round(num * Math.pow(base, idx)));
  };
  return input.split('\n').map((line) => one(line)).join('\n');
}

// ---- factor -----------------------------------------------------------------

/**
 * coreutils `factor` - prime factorization. Processes each whitespace token.
 * Output is space-separated prime factors (e.g. 360 -> "2 2 2 3 3 5").
 */
export function factor(input) {
  if (typeof input !== 'string') input = String(input);
  const tokens = input.split(/\s+/).filter(Boolean);
  const one = (tok) => {
    let n = parseInt(tok, 10);
    if (Number.isNaN(n) || n < 0) return `factor: '${tok}' is not a valid positive integer`;
    if (n < 2) return String(n);
    const factors = [];
    while (n % 2 === 0) { factors.push(2); n /= 2; }
    for (let d = 3; d * d <= n; d += 2) {
      while (n % d === 0) { factors.push(d); n /= d; }
    }
    if (n > 1) factors.push(n);
    return factors.join(' ');
  };
  return tokens.map(one).join('\n');
}
