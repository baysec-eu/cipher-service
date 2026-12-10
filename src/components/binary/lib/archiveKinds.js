// Archive contents: which executable / script entries a container type normally holds (jar classes,
// apk dex / native libraries, source or library archives) and which are out of place.
// ---- archive contents: what a container type normally holds ---------------------------------------
const SRC_EXT = /\.(py|pyc|pyi|pyw|rb|pl|pm|php|js|mjs|cjs|ts|tsx|jsx|go|rs|c|h|cc|cpp|hpp|cs|java|kt|scala|swift|m|sh|bash|zsh|lua|r|sql|md|rst|txt|json|ya?ml|toml|ini|cfg|xml|html?|css|scss|in|mk|cmake|gradle|lock|csv|tsv|svg|po|mo|pem|typed)$/i;
const RISKY_EXT = /\.(exe|scr|com|pif|cpl|dll|sys|msi|lnk|url|hta|wsf|wsh|vbs|vbe|jse|bat|cmd|ps1|psm1|reg|iso|img|vhdx?)$/i;
const DOUBLE_EXT = /\.(pdf|docx?|xlsx?|pptx?|rtf|txt|jpe?g|png|gif|zip|rar)\.[a-z0-9]{2,4}$/i;
export function containerKind(ar, ext) {
  const files = (ar.entries || []).filter((e) => !e.isDir);
  const names = new Set(files.map((e) => String(e.path)));
  const x = String(ext || '').toLowerCase();
  if (/^(jar|war|ear|aar)$/.test(x) || (names.has('META-INF/MANIFEST.MF') && files.filter((e) => /\.class$/i.test(e.path)).length >= files.length / 2)) return { id: 'jar', label: 'a Java archive' };
  if (/^(apk|aab|xapk|apks)$/.test(x) || (names.has('AndroidManifest.xml') && files.some((e) => /^classes\d*\.dex$/.test(e.path)))) return { id: 'apk', label: 'an Android package' };
  const src = files.filter((e) => SRC_EXT.test(e.path) || /(^|\/)__pycache__\//.test(e.path)).length;
  if (files.length >= 3 && src / files.length >= 0.6) return { id: 'source', label: 'a source / library archive' };
  return { id: 'other', label: 'an archive' };
}
export function expectedCode(e, inf, kind) {
  const p = String(e.path || '');
  // a script that runs a shell or decoded code is never "expected", whatever the archive around it holds
  if (inf.mismatch || DOUBLE_EXT.test(p) || inf.family === 'shortcut' || inf.shellExec) return false;
  if (kind.id === 'jar') return /\.(class|jar)$/i.test(p);
  if (kind.id === 'apk') return /(^|\/)classes\d*\.dex$/.test(p) || /^lib\/[^/]+\/[^/]+\.so$/.test(p) || /\.(jar|dex|class)$/i.test(p);
  if (kind.id === 'source') return !RISKY_EXT.test(p) && (inf.family === 'script' || SRC_EXT.test(p) || /\.py[co]$/i.test(p));
  return false;
}

/** Split executable / script entries into those the container type normally holds and the rest. */
export function classifyCodeEntries(ar, ext, execs, info) {
  const kind = containerKind(ar, ext);
  const expected = execs.filter((e) => expectedCode(e, info[e.index] || {}, kind));
  return { kind, expected, unexpected: execs.filter((e) => !expected.includes(e)) };
}
