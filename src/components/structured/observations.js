// Data view: decoder findings as plain observations (the severity is shown
// separately as a chip), US spelling, and no developer wording (option names
// such as opts.limits.maxDepth); the limit itself is changed with a control.

const US = [
  [/\bunrecognis/gi, 'unrecogniz'], [/\brecognis/gi, 'recogniz'], [/\bserialis/gi, 'serializ'], [/\bdeserialis/gi, 'deserializ'],
  [/\bnormalis/gi, 'normaliz'], [/\binitialis/gi, 'initializ'], [/\borganis/gi, 'organiz'], [/\bauthoris/gi, 'authoriz'],
  [/\banalys(e|ed|es|ing)\b/gi, 'analyz$1'], [/\bcolour/gi, 'color'], [/\bbehaviour/gi, 'behavior'], [/\bcancelled\b/gi, 'canceled'],
  [/\blicence\b/gi, 'license'], [/\bcentre\b/gi, 'center'], [/\bminimis/gi, 'minimiz'], [/\bmaximis/gi, 'maximiz'],
];

/** British -> US spelling in UI text (keeps the case of the first letter). */
export function usSpelling(s) {
  let out = String(s == null ? '' : s);
  for (const [re, rep] of US) out = out.replace(re, (m, g1) => { const r = rep.replace('$1', g1 || ''); return m[0] === m[0].toUpperCase() ? r[0].toUpperCase() + r.slice(1) : r; });
  return out;
}

/** Remove "Raise opts.limits... to ..." style developer instructions. */
export function stripDevWording(s) {
  return String(s || '')
    .replace(/[;,.]?\s*Raise (?:opts\.)?limits(?:\.[A-Za-z]+)? to [^.;]*[.;]?/gi, '.')
    .replace(/\s*\(raise the (?:limit|limit parameter)[^)]*\)/gi, '')
    .replace(/\bopts\.limits\.([A-Za-z]+)/g, (m, k) => LIMIT_NAMES[k] || 'the limit')
    .replace(/\.\s*\./g, '.')
    .replace(/;\s*\./g, '.')
    .trim();
}

const LIMIT_NAMES = { maxDepth: 'the nesting depth limit', maxNodes: 'the node limit', maxLayerBytes: 'the size limit', maxTotalBytes: 'the size limit', maxRatio: 'the size limit', maxDetectMs: 'the detection time limit' };

const shortRel = (s) => String(s)
  .replace(/\b(\d+)\s*hours?\b/g, '$1 h').replace(/\b(\d+)\s*minutes?\b/g, '$1 min').replace(/\b(\d+)\s*seconds?\b/g, '$1 s');

const COMMAND = /(^|\.)(system|popen\d?|spawn\w*|exec\w*|call|check_output|check_call|run|getoutput|getstatusoutput|startfile|eval|compile|__import__)$|^(subprocess|commands|pty)\./i;

/**
 * { severity, title, detail, path } -> { severity, title, detail, path, limit }
 * limit: 'size' | 'depth' | 'time' | null when the finding is a limit that can be changed.
 */
export function observe(f) {
  const sev = String(f.severity || 'info').toLowerCase();
  let title = String(f.title || '');
  let detail = String(f.detail || '');
  let limit = null;
  let m;
  if (/^token expired$/i.test(title) || /^certificate expired$/i.test(title) || /^key expired$/i.test(title) || /^subject confirmation expired$/i.test(title)) {
    const rel = /\(([^)]*?)\s+ago\)/.exec(detail) || /(\d+ days?) ago/.exec(detail);
    const what = /^certificate/i.test(title) ? 'Certificate expired' : /^key/i.test(title) ? 'Key expired' : /^subject/i.test(title) ? 'Subject confirmation expired' : 'Expired';
    title = rel ? `${what} ${shortRel(rel[1])} ago` : `${what}`;
    detail = detail.replace(/\s*\([^)]*ago\)\.?/, '').replace(/\.$/, '');
  } else if (/^token not yet valid$/i.test(title)) {
    const rel = /\(in ([^)]*)\)/.exec(detail);
    title = rel ? `Not valid for another ${shortRel(rel[1])}` : 'Not valid yet';
    detail = detail.replace(/\s*\(in [^)]*\)\.?/, '').replace(/\.$/, '');
  } else if ((m = /^dangerous callable imported:\s*(.+)$/i.exec(title))) {
    const fn = m[1].trim();
    title = COMMAND.test(fn) ? `Imports ${fn} (runs a command on load)` : `Imports ${fn} (called on load)`;
    detail = detail.replace(/^Loading this pickle resolves [^ ]+ /, 'Resolved on load ');
  } else if ((m = /^call to\s+(.+)$/i.exec(title))) {
    title = `Calls ${m[1].trim()} on load`;
  } else if (/^possible decompression bomb$/i.test(title)) {
    title = 'Decoding stopped at the size limit';
    limit = 'size';
  } else if (/^resource limit reached$/i.test(title)) {
    title = 'Output is partial: a limit was reached';
    limit = /node/i.test(detail) ? 'size' : 'size';
  } else if (/^nesting limit reached$/i.test(title)) {
    title = 'Deeper nesting not opened';
    limit = 'depth';
  }
  if (!limit && /raise (?:opts\.)?limits?\b/i.test(f.detail || '')) limit = /maxDepth|nest/i.test(f.detail) ? 'depth' : /maxDetectMs|time/i.test(f.detail) ? 'time' : 'size';
  title = usSpelling(title);
  title = title.charAt(0).toUpperCase() + title.slice(1);
  detail = usSpelling(stripDevWording(detail));
  return { ...f, severity: sev, title, detail, limit };
}

/** Detection notes: plain wording and which limit, if any, they name. */
export function observeNote(n) {
  const s = String(n || '');
  const limit = /TIME limit|maxDetectMs/i.test(s) ? 'time' : /limit reached/i.test(s) ? 'size' : null;
  let text = usSpelling(stripDevWording(s));
  if (limit === 'time') text = text.replace(/detection stopped by the TIME limit \(([^)]*)\)/i, 'Detection stopped at the time limit ($1)');
  return { text: text.charAt(0).toUpperCase() + text.slice(1), limit };
}

// ---- limit presets (the control that replaces "Raise opts.limits") ----------

const MB = 1024 * 1024;
export const SIZE_STEPS = [1, 4, 16, 64];
export const DEPTH_STEPS = [512, 2048, 8192, 32768];
export const TIME_STEPS = [4000, 15000, 60000, 240000];

export function fmtMB(bytes) {
  return bytes >= 1024 * MB ? `${Math.round(bytes / 1024 / MB)} GB` : `${Math.round(bytes / MB)} MB`;
}

/** Options for a limit control: [{ value, label }] and the current value. */
export function limitOptions(kind, limits, defaults) {
  const d = defaults || {};
  const l = { ...d, ...(limits || {}) };
  if (kind === 'depth') {
    return { current: l.maxDepth || 512, options: DEPTH_STEPS.map((v) => ({ value: v, label: `${v.toLocaleString('en-US')} levels` })) };
  }
  if (kind === 'time') {
    return { current: l.maxDetectMs || 4000, options: TIME_STEPS.map((v) => ({ value: v, label: `${v / 1000} s` })) };
  }
  const base = d.maxTotalBytes || 256 * MB;
  const cur = Math.max(1, Math.round((l.maxTotalBytes || base) / base));
  return { current: cur, options: SIZE_STEPS.map((k) => ({ value: k, label: `${fmtMB(base * k)} unpacked` })) };
}

/** New limits object for a choice in a limit control. */
export function applyLimit(kind, value, limits, defaults) {
  const d = defaults || {};
  const next = { ...(limits || {}) };
  if (kind === 'depth') next.maxDepth = value;
  else if (kind === 'time') next.maxDetectMs = value;
  else {
    for (const k of ['maxLayerBytes', 'maxTotalBytes', 'maxRatio', 'maxNodes']) if (d[k]) next[k] = d[k] * value;
    if (!d.maxTotalBytes) { next.maxTotalBytes = 256 * MB * value; next.maxLayerBytes = 64 * MB * value; }
  }
  return next;
}
