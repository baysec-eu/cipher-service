/**
 * Build / source path extraction from executables (PDB paths, Go / Rust / C
 * source paths, developer project directories).
 *
 * Linear by construction: the bytes are split once into printable runs (ASCII
 * plus valid UTF-8 sequences, and UTF-16LE text), and every run is walked once
 * with anchored checks. Path candidates never overlap, so the work is
 * proportional to the input size; there are no backtracking regular
 * expressions over unbounded text.
 *
 * Classification ranks project paths first and groups standard-library and
 * dependency-cache paths (Go GOROOT and module cache, Rust std and cargo
 * registry, C runtime sources) so a Go binary with 650 standard-library files
 * still shows the one project file on top. Nothing is dropped: grouped paths
 * are listed in full by the report.
 */

const MAX_PATH_CHARS = 4096; // longer "paths" are text blobs, not paths
const MIN_PATH_CHARS = 6;
const SPACE_PEEK = 64; // a space continues a path only if a separator follows within this many characters

// Characters that never occur inside a path on any platform we report.
const BAD = new Set(['"', '<', '>', '|', '*', '?', '\t', '\r', '\n']);

function isUnixStartBoundary(prev) {
  return prev === undefined || prev === ' ' || prev === '=' || prev === '(' || prev === ',' || prev === ';' || prev === '\'' || prev === '[' || prev === '{' || prev === '@';
}
const isAlnum = (c) => c !== undefined && /[A-Za-z0-9]/.test(c);

// ---------------------------------------------------------------------------
// printable runs: ASCII 0x20..0x7e plus valid UTF-8 multi-byte sequences
// ---------------------------------------------------------------------------
function utf8Len(b, i) {
  const c = b[i];
  let n = 0;
  let cp = 0;
  if (c >= 0xc2 && c <= 0xdf) { n = 2; cp = c & 0x1f; }
  else if (c >= 0xe0 && c <= 0xef) { n = 3; cp = c & 0x0f; }
  else if (c >= 0xf0 && c <= 0xf4) { n = 4; cp = c & 0x07; }
  else return 0;
  if (i + n > b.length) return 0;
  for (let k = 1; k < n; k++) {
    const d = b[i + k];
    if ((d & 0xc0) !== 0x80) return 0;
    cp = (cp << 6) | (d & 0x3f);
  }
  if ((n === 3 && cp < 0x800) || (n === 4 && (cp < 0x10000 || cp > 0x10ffff)) || (cp >= 0xd800 && cp <= 0xdfff)) return 0;
  if (cp >= 0x80 && cp < 0xa0) return 0; // C1 controls
  return n;
}

let TD = null;
function decodeUtf8(sub) {
  if (!TD && typeof TextDecoder !== 'undefined') TD = new TextDecoder('utf-8');
  if (TD) return TD.decode(sub);
  let s = '';
  for (let i = 0; i < sub.length; i++) s += String.fromCharCode(sub[i]);
  return s;
}

/** Calls cb(text, offset, encoding) for every run of >= minLen characters. */
export function forEachTextRun(bytes, minLen, cb, { needSep = false } = {}) {
  const n = bytes.length;
  let start = -1;
  let chars = 0;
  let sep = false;
  for (let i = 0; i < n;) {
    const c = bytes[i];
    let step = 0;
    if (c >= 0x20 && c <= 0x7e) step = 1;
    else if (c >= 0xc2) step = utf8Len(bytes, i);
    if (step) {
      if (start < 0) { start = i; chars = 0; sep = false; }
      if (c === 0x2f || c === 0x5c || c === 0x2e) sep = true;
      chars++;
      i += step;
    } else {
      if (start >= 0 && chars >= minLen && (sep || !needSep)) cb(decodeUtf8(bytes.subarray(start, i)), start, 'utf8');
      start = -1;
      i++;
    }
  }
  if (start >= 0 && chars >= minLen && (sep || !needSep)) cb(decodeUtf8(bytes.subarray(start, n)), start, 'utf8');
  // UTF-16LE: ASCII printable and Latin / Greek / Cyrillic letters, both alignments
  for (let align = 0; align < 2; align++) {
    let s = -1;
    let parts = [];
    let buf = [];
    const flush = (end) => {
      if (s >= 0 && buf.length + parts.length * 4096 >= minLen) {
        parts.push(String.fromCharCode.apply(null, buf));
        cb(parts.join(''), s, 'utf16le');
      }
      s = -1; parts = []; buf = [];
      void end;
    };
    for (let i = align; i + 1 < n; i += 2) {
      const u = bytes[i] | (bytes[i + 1] << 8);
      if ((u >= 0x20 && u <= 0x7e) || (u >= 0xa0 && u <= 0x52f)) {
        if (s < 0) s = i;
        buf.push(u);
        if (buf.length === 4096) { parts.push(String.fromCharCode.apply(null, buf)); buf = []; }
      } else flush(i);
    }
    flush(n);
  }
}

// ---------------------------------------------------------------------------
// path scanning inside one run
// ---------------------------------------------------------------------------
// Walks forward from `s` while characters are valid path characters. A space
// continues the path only when another separator follows within SPACE_PEEK
// characters with no further space (e.g. "C:\Program Files\x", "/Users/John Doe/p");
// "C:\x\tool.exe -arg" stops at the space.
function pathEnd(t, s, sep) {
  const n = t.length;
  let i = s;
  while (i < n) {
    const c = t[i];
    if (BAD.has(c)) break;
    if (c === ' ') {
      let j = i + 1;
      const lim = Math.min(n, i + 1 + SPACE_PEEK);
      let ok = false;
      while (j < lim) {
        const d = t[j];
        if (d === ' ' || d === ':' || d === '=' || BAD.has(d)) break;
        if (d === sep) { ok = j > i + 1 && t[i + 1] !== '-'; break; }
        j++;
      }
      if (!ok) break;
      i = j;
      continue;
    }
    i++;
  }
  // trailing punctuation is not part of a path
  while (i > s && /[\s.,;:)\]}'`]/.test(t[i - 1])) i--;
  return i;
}

// Regular-expression fragments and format strings look like paths ("/(?:home|...)", "C:\\%s\\%d").
const FRAGMENT = /\(\?|\[\^|\\[dswDSW](?=[\\/+*?)\]{]|$)|\\\.|\{\d+,?\d*\}|\.\*|\.\+|\$\)|%[0-9.]*[sdxXuSlz]/;

function validPath(p, kind) {
  if (p.length < MIN_PATH_CHARS || p.length > MAX_PATH_CHARS) return false;
  if (FRAGMENT.test(p)) return false;
  if (/[\u0000-\u001f]/.test(p)) return false;
  if (kind === 'unix') {
    const seg = p.split('/').filter(Boolean);
    if (seg.length < 2) return false;
    if (seg.some((x) => x.length > 255)) return false;
    if (!seg.some((x) => /[A-Za-z\u00c0-\uffff]{2}/.test(x))) return false;
    if (/^\/[0-9./]+$/.test(p)) return false; // dates, fractions
    if (p.includes(':')) return false; // metric names ("/gc/pauses:seconds"), URLs without scheme, glued strings
    if (/\/\/./.test(p.slice(1))) return false;
    return true;
  }
  if (kind === 'win' || kind === 'unc') {
    const body = kind === 'win' ? p.replace(/^(?:\\\\\?\\)?[A-Za-z]:\\/, '') : p.replace(/^\\\\/, '');
    const seg = body.split('\\').filter(Boolean);
    if (!seg.length || (kind === 'unc' && seg.length < 2)) return false;
    if (seg.some((x) => x.length > 255)) return false;
    if (!seg.some((x) => /[A-Za-z\u00c0-\uffff]{2}/.test(x))) return false;
    if (/\\\\/.test(body)) return false; // escaped source string, or two paths glued together
    return true;
  }
  if (kind === 'pdbname') return /^[\w\u00c0-\uffff.+ -]{1,255}\.pdb$/i.test(p);
  return false;
}

// Languages whose string literals are not NUL-terminated (Rust, Go) glue a source
// path to the next string: "src/slice.rs/private/tmp/...", "quicksort.rsmid",
// "slice.rsInvalid". A path ends right after a distinctive source extension that
// is followed by more text.
const GLUE = /\.(?:rs|go|pdb|cpp|cxx|hpp|zig|nim|swift)(?=[^\s"'<>|*?])/g;
const LONGER_EXT = /^\.(?:rs(?:t|s|rc)|gox?\b|pdb_?)/i;
function unglue(p) {
  GLUE.lastIndex = 0;
  let m;
  while ((m = GLUE.exec(p))) {
    const end = m.index + m[0].length;
    const next = p[end];
    // real names: "x.go.orig", "a.rs_old", "b.go2"; anything else glued on is the next string
    if (/[0-9]/.test(next) || /^(?:\.(?:orig|bak|old|tmp|in|swp|txt|md|json)|[_-](?:old|bak|test|tests|orig))$/i.test(p.slice(end))) continue;
    if (LONGER_EXT.test(p.slice(m.index, end + 2)) && /[a-z]/.test(next)) {
      // ".rst", ".rss", ".rsrc": only a real extension when the name ends there
      const rest = /^[a-z]+/.exec(p.slice(end))[0];
      if (['t', 's', 'rc'].includes(rest)) continue;
    }
    return end;
  }
  return p.length;
}

/** Yields { path, kind } for every path in the text run (non-overlapping, linear). */
function scanRun(t, out) {
  const n = t.length;
  let gluedAt = -1; // a path that ended at a glue point lets the next one start without a boundary
  for (let i = 0; i < n; i++) {
    const c = t[i];
    // Windows drive path (optionally \\?\ prefixed)
    if (c === ':' && i >= 1 && t[i + 1] === '\\' && /[A-Za-z]/.test(t[i - 1]) && !isAlnum(t[i - 2])) {
      let s = i - 1;
      if (s >= 4 && t.slice(s - 4, s) === '\\\\?\\') s -= 4;
      let e = pathEnd(t, i + 2, '\\');
      const cut = unglue(t.slice(s, e));
      if (s + cut < e) e = s + cut;
      const p = t.slice(s, e);
      if (validPath(p, 'win')) out.push({ path: p, kind: 'win' });
      i = Math.max(i, e - 1);
      continue;
    }
    // UNC path \\server\share\...
    if (c === '\\' && t[i + 1] === '\\' && isAlnum(t[i + 2]) && (i === 0 || !/[\\\w]/.test(t[i - 1]))) {
      const e = pathEnd(t, i + 2, '\\');
      const p = t.slice(i, e);
      if (validPath(p, 'unc')) out.push({ path: p, kind: 'unc' });
      i = Math.max(i, e - 1);
      continue;
    }
    // absolute Unix path, only at a token boundary (never from the middle of a longer path)
    if (c === '/' && t[i + 1] !== '/' && t[i + 1] !== undefined && t[i + 1] !== ' ' && (gluedAt === i || isUnixStartBoundary(i ? t[i - 1] : undefined))) {
      let e = pathEnd(t, i + 1, '/');
      const cut = unglue(t.slice(i, e));
      if (i + cut < e) { e = i + cut; gluedAt = e; }
      const p = t.slice(i, e);
      if (validPath(p, 'unix')) out.push({ path: p, kind: 'unix' });
      i = Math.max(i, e - 1);
      continue;
    }
  }
  // a bare PDB file name that is the whole run ("app.pdb")
  if (n <= 260 && /\.pdb$/i.test(t) && !/[\\/]/.test(t) && validPath(t.trim(), 'pdbname')) out.push({ path: t.trim(), kind: 'pdbname' });
}

// ---------------------------------------------------------------------------
// classification
// ---------------------------------------------------------------------------
export const PATH_GROUPS = {
  project: 'Project / developer paths',
  go_std: 'Go standard library',
  go_mod: 'Go module cache (third-party modules)',
  rust_std: 'Rust standard library',
  rust_dep: 'Rust crate registry / git cache (third-party crates)',
  c_runtime: 'C / C++ runtime and toolchain sources',
  system: 'System / SDK paths'
};

function detectGoRoots(paths) {
  const roots = new Set();
  for (const p of paths) {
    const m = /^(.*)\/src\/runtime\/[^/]+\.(?:go|s)$/.exec(p);
    if (m) roots.add(m[1] + '/src/');
  }
  return [...roots];
}

export function classifyPath(p, goRoots = []) {
  const low = p.toLowerCase();
  for (const r of goRoots) if (p.startsWith(r)) return 'go_std';
  if (p.startsWith('$GOROOT/') || /\/go\/src\/(?:runtime|internal|syscall|reflect|sync|fmt|os|net|crypto|strconv|strings|unicode|vendor)\//.test(p) && /\/libexec\/src\/|\/usr\/(?:local\/)?(?:lib\/)?go\/src\//.test(p)) return 'go_std';
  if (/\/pkg\/mod\/|[\\/]go[\\/]pkg[\\/]mod[\\/]/.test(p)) return 'go_mod';
  if (/^\/rustc\/[0-9a-f]{40}\//.test(p) || /\/rustc-[\d.]+(?:-[\w.]+)?-src\/(?:library|vendor|src)\//.test(p) || /[\\/]\.rustup[\\/]toolchains[\\/]/.test(low) || /^[a-z]:\\rustc\\[0-9a-f]{40}\\/.test(low)) return 'rust_std';
  if (/[\\/]\.?cargo[\\/](?:registry|git)[\\/]/.test(low)) return 'rust_dep';
  if (/[\\/](?:vctools|minkernel)[\\/]crts?[\\/]|[\\/]vccrt[\\/]|[\\/]crt[\\/]src[\\/]|[\\/]ucrt[\\/]|\\dd\\vctools\\/.test(low)) return 'c_runtime';
  if (/mingw-w64-(?:crt|libraries|headers|v\d)|[\\/]libgcc[\\/]|[\\/]gcc-[\d.]+[\\/]|[\\/]libstdc\+\+-v3[\\/]|[\\/]mingw-w64-crt[\\/]|[\\/]glibc-[\d.]+[\\/]|[\\/]musl-[\d.]+[\\/]|[\\/]compiler-rt[\\/]|[\\/]llvm-project[\\/]/.test(low)) return 'c_runtime';
  if (/[\\/][\w.-]*-(?:w64-mingw32|linux-gnu|apple-darwin[\d.]*)[\\/](?:include|lib|sys-root)\b|\/cellar\/(?:mingw-w64|gcc|llvm|binutils)\//.test(low)) return 'c_runtime';
  if (/^\/(?:usr|lib|lib64|bin|sbin|etc|proc|sys|dev|system|library\/developer\/commandlinetools|applications\/xcode[^/]*\.app)\//.test(low) || /^[a-z]:\\(?:windows|program files(?: \(x86\))?\\(?:microsoft visual studio|windows kits))\\/.test(low)) return 'system';
  return 'project';
}

/**
 * Extract and classify every build / source path in the bytes.
 * -> { paths: [{ path, kind, group, offset, encoding }], groups: { group: [entries] }, goRoots }
 */
export function extractBuildPaths(bytes, { exclude = [] } = {}) {
  const found = new Map();
  const excl = exclude.filter(Boolean);
  forEachTextRun(bytes, MIN_PATH_CHARS, (t, off, enc) => {
    if (!/[\\/:.]/.test(t)) return;
    const local = [];
    scanRun(t, local);
    for (const x of local) {
      if (found.has(x.path)) continue;
      if (excl.some((e) => e === x.path || (x.path.length >= 8 && e.endsWith(x.path)))) continue;
      found.set(x.path, { ...x, offset: off, encoding: enc });
    }
  }, { needSep: true });
  const all = [...found.values()];
  const goRoots = detectGoRoots(all.map((x) => x.path));
  const groups = {};
  for (const k of Object.keys(PATH_GROUPS)) groups[k] = [];
  for (const x of all) {
    x.group = x.kind === 'pdbname' ? 'project' : classifyPath(x.path, goRoots);
    groups[x.group].push(x);
  }
  // project paths: PDB and source files first, then directories; stable by offset otherwise
  const rank = (x) => (/\.pdb$/i.test(x.path) ? 0 : /\.(?:go|rs|c|cc|cpp|cxx|h|hpp|cs|vb|fs|nim|zig|d|swift|m|mm|pas|dpr)$/i.test(x.path) ? 1 : 2);
  groups.project.sort((a, b) => rank(a) - rank(b) || a.offset - b.offset);
  return { paths: all, groups, goRoots };
}
