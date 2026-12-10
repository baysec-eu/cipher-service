// Parameter schema: the single source of truth for how an operation's
// parameters look (label, control, options, description), what their default
// is, and how a value is checked before it reaches the operation.
//
//   paramDef(opId, name)        definition = parameterDefinitions[name] merged
//                               with operationParameters[opId].overrides[name]
//   paramDefault(opId, name)    overrides.default > operationParameters.defaults >
//                               definition default
//   defaultParamsFor(op)        initial params of a new step
//   resolveParamValue(...)      value passed to the operation
//   paramProblem(...)           what is wrong with one value (or '')
//   stepWarnings(step, op)      problems to show on a step
//   isParamVisible(opId, name, params)  showIf / visibleIf
//   isSecretParam(opId, name, value)    value must not be printed or stored silently
//
// ONE rule for values (enforced here, used by the run, the step card and the
// graph):
//   absent (undefined / null)      -> the default applies; the field shows the
//                                     default as its value
//   explicit ''                    -> passed through as empty, EXCEPT for a
//                                     required field (a number with a numeric
//                                     default, or `required: true`): then it is
//                                     an error naming the field
//   explicit 0 / false             -> a value; reaches the operation
//   non-number in a number field   -> error
//   non-integer in an integer field -> error (2.7 is not silently 2)
//   numbers are stored as numbers  -> normalizeParamValue (on edit and on load)
//
// Secrets: a definition may carry `secret`:
//   true            always secret (passwords, passphrases, symmetric / HMAC keys,
//                   private keys, tokens)
//   'unlessPublic'  key field that may hold either half: secret unless the value
//                   is only a public key
//   'ifPrivate'     public-key field: secret only when a private key was pasted
// Secret values are masked in fields, never printed in badges or summaries, and
// Save / Export ask before writing them.

import { parameterDefinitions, operationParameters } from './parameterDefinitions.js';
import { keyHasPrivate, keyIsPublicOnly, summarizeKeyField } from './crypto/keyLoader.js';
import { toBytes, autoReadings, autoChoice, sizesText } from './crypto/paramBytes.js';
import { sha256 } from '@noble/hashes/sha2.js';

export function paramDef(opId, name) {
  const base = parameterDefinitions[name];
  const ov = opId && operationParameters[opId] && operationParameters[opId].overrides
    ? operationParameters[opId].overrides[name] : undefined;
  if (!base && !ov) return null;
  return ov ? { ...(base || {}), ...ov } : base;
}

export function hasOwnDefault(opId, name) {
  const ov = opId && operationParameters[opId] && operationParameters[opId].overrides
    ? operationParameters[opId].overrides[name] : undefined;
  if (ov && Object.prototype.hasOwnProperty.call(ov, 'default')) return true;
  const od = opId && operationParameters[opId] && operationParameters[opId].defaults;
  if (od && Object.prototype.hasOwnProperty.call(od, name)) return true;
  const d = parameterDefinitions[name];
  return !!(d && Object.prototype.hasOwnProperty.call(d, 'default'));
}

export function paramDefault(opId, name) {
  const ov = opId && operationParameters[opId] && operationParameters[opId].overrides
    ? operationParameters[opId].overrides[name] : undefined;
  if (ov && Object.prototype.hasOwnProperty.call(ov, 'default')) return ov.default;
  const od = opId && operationParameters[opId] && operationParameters[opId].defaults;
  if (od && Object.prototype.hasOwnProperty.call(od, name)) return od[name];
  const d = parameterDefinitions[name];
  return d ? d.default : undefined;
}

const isEmpty = (v) => v === undefined || v === null || (typeof v === 'string' && v.trim() === '');

// ---- variable references ---------------------------------------------------------
// A value that is exactly "$name" takes the run variable `name` (the engine
// substitutes it in the right form); "${name}" inside text is interpolation and
// is left as typed. A reference is not validated as a number / option and is
// never a secret value itself (the variable carries its own secret flag).
const VAR_REF_RE = /^\s*\$([A-Za-z_][A-Za-z0-9_]*)\s*$/;
export function variableRef(value) {
  if (typeof value !== 'string') return null;
  const m = VAR_REF_RE.exec(value);
  return m ? m[1] : null;
}
/** Field-level problem for a reference ('' when fine). variables: [{ name }]. */
export function variableProblem(value, variables) {
  const name = variableRef(value);
  if (!name) return '';
  return (variables || []).some((v) => v && v.name === name) ? '' : `variable $${name} is not set`;
}

/** Initial params for a new step: every declared parameter with its default. */
export function defaultParamsFor(op) {
  const params = {};
  for (const name of (op && op.params) || []) {
    if (name === 'variableManager') continue;
    // newStepDefault: what a NEW step starts with when it differs from the
    // value an absent parameter means (old recipes keep the legacy behaviour)
    const def = paramDef(op.id, name);
    const d = def && Object.prototype.hasOwnProperty.call(def, 'newStepDefault') ? def.newStepDefault : paramDefault(op.id, name);
    params[name] = d === undefined || d === null ? '' : normalizeParamValue(op.id, name, d);
  }
  return params;
}

export function toBool(v) {
  if (typeof v === 'boolean') return v;
  const s = String(v).trim().toLowerCase();
  return s === 'true' || s === '1' || s === 'yes' || s === 'on';
}

function isNumeric(v) {
  if (typeof v === 'number') return Number.isFinite(v);
  const s = String(v).trim();
  if (s === '') return false;
  if (/^[-+]?0x[0-9a-f]+$/i.test(s)) return true;
  return Number.isFinite(Number(s));
}

// ---- integer / float ------------------------------------------------------
// Integer parameter ids registered by the operation registry (index.js
// parameterTypes); a number definition is integer unless it is marked
// `float: true` or its default / step / min / max is fractional.
const INTEGER_IDS = new Set();
export function registerIntegerParams(ids) { for (const id of ids || []) INTEGER_IDS.add(id); }

export function isIntegerParam(opId, name) {
  const def = paramDef(opId, name);
  if (!def || def.type !== 'number') return false;
  if (def.integer === true) return true;
  if (def.float === true) return false;
  const frac = (x) => typeof x === 'number' && !Number.isInteger(x);
  const d = paramDefault(opId, name);
  if (frac(d) || frac(def.min) || frac(def.max) || (def.step !== undefined && def.step !== 1 && def.step !== '1')) return false;
  return true;
}

/** Whether an empty value is an error for this parameter. */
export function isRequiredParam(opId, name) {
  const def = paramDef(opId, name);
  if (!def) return false;
  if (def.required === true) return true;
  if (def.required === false) return false;
  if (def.type === 'number') {
    const d = paramDefault(opId, name);
    return typeof d === 'number' ? Number.isFinite(d) : (d !== undefined && d !== null && String(d).trim() !== '' && isNumeric(d));
  }
  return false;
}

/**
 * Store numbers as numbers: a decimal numeric string in a number field becomes
 * a Number (hex text like 0x10 and values beyond 2^53 stay as typed, so nothing
 * is lost). Anything else is returned unchanged (validation reports it).
 */
export function normalizeParamValue(opId, name, v) {
  const def = paramDef(opId, name);
  if (!def || def.type !== 'number' || typeof v !== 'string') return v;
  const s = v.trim();
  if (s === '' || !/^[-+]?(\d+\.?\d*|\.\d+)(e[-+]?\d+)?$/i.test(s)) return v;
  const n = Number(s);
  if (!Number.isFinite(n)) return v;
  if (Number.isInteger(n) && !Number.isSafeInteger(n)) return v;
  return n;
}

/** Normalise every number parameter of a steps tree (recipe load). Pure. */
export function normalizeStepsParams(steps) {
  return (steps || []).map((st) => {
    if (!st || typeof st !== 'object') return st;
    if (st.kind === 'loop') return { ...st, steps: normalizeStepsParams(st.steps) };
    if (!st.params || typeof st.params !== 'object') return st;
    let changed = false;
    const params = {};
    for (const [k, v] of Object.entries(st.params)) {
      const n = normalizeParamValue(st.id, k, v);
      if (n !== v) changed = true;
      params[k] = n;
    }
    return changed ? { ...st, params } : st;
  });
}

const fieldName = (def, name) => `"${(def && def.label) || name}"`;

/**
 * What is wrong with a value ('' when nothing). `raw` undefined means absent
 * (the default applies).
 */
export function paramProblem(opId, name, raw) {
  const def = paramDef(opId, name);
  if (!def) return '';
  if (variableRef(raw)) return '';
  let v = raw;
  if (v === undefined || v === null) {
    if (!hasOwnDefault(opId, name)) return def.required === true ? `${fieldName(def, name)} is empty - enter a value` : '';
    v = paramDefault(opId, name);
  }
  if (isEmpty(v)) {
    if (!isRequiredParam(opId, name)) return '';
    return def.type === 'number' ? `${fieldName(def, name)} is empty - enter a number` : `${fieldName(def, name)} is empty - enter a value`;
  }
  if (def.type === 'number') {
    if (!isNumeric(v)) return `${fieldName(def, name)} must be a number (got "${String(v).slice(0, 30)}")`;
    const s = String(v).trim();
    if (isIntegerParam(opId, name) && !/^[-+]?0x/i.test(s) && !Number.isInteger(Number(s))) {
      return `${fieldName(def, name)} must be a whole number (got ${s})`;
    }
    // out of range is an error that blocks the step (never a silent substitute)
    const n = /^[-+]?0x/i.test(s) ? (s.startsWith('-') ? -1 : 1) * Number(BigInt(s.replace(/^[-+]/, ''))) : Number(s);
    const { min, max } = paramBounds(opId, name);
    if (typeof min === 'number' && n < min) return `${fieldName(def, name)} must be at least ${min} (got ${s})`;
    if (typeof max === 'number' && n > max) return `${fieldName(def, name)} must be at most ${max} (got ${s})`;
  }
  return '';
}

// Every number parameter has bounds; a definition without a max gets a
// generic ceiling so no value can freeze the tab.
export const DEFAULT_NUMBER_MAX = 1e7;
export function paramBounds(opId, name) {
  const def = paramDef(opId, name) || {};
  if (def.type !== 'number') return {};
  return { min: typeof def.min === 'number' ? def.min : undefined, max: typeof def.max === 'number' ? def.max : DEFAULT_NUMBER_MAX };
}

/**
 * The value handed to the operation for one parameter. Throws a clear error
 * (naming the field) instead of silently substituting a default or truncating.
 */
export function resolveParamValue(opId, name, raw) {
  const def = paramDef(opId, name);
  if (!def) return raw;
  let v = raw;
  if ((v === undefined || v === null) && hasOwnDefault(opId, name)) v = paramDefault(opId, name);
  const problem = paramProblem(opId, name, raw);
  if (problem) throw new Error(problem);
  if (def.type === 'boolean' && !isEmpty(v)) {
    const b = toBool(v);
    return def.boolForm === 'string' ? (b ? 'true' : 'false') : b;
  }
  if (def.type === 'number' && !isEmpty(v)) {
    if (typeof v === 'string') {
      const n = normalizeParamValue(opId, name, v);
      return n;
    }
  }
  return v;
}

/** showIf: { otherParam: value | [values] } ; visibleIf: (params) => bool */
export function isParamVisible(opId, name, params = {}) {
  const def = paramDef(opId, name);
  if (!def) return true;
  if (typeof def.visibleIf === 'function') {
    try { return !!def.visibleIf(params || {}); } catch { return true; }
  }
  if (def.showIf && typeof def.showIf === 'object') {
    for (const [other, want] of Object.entries(def.showIf)) {
      let cur = params ? params[other] : undefined;
      if (isEmpty(cur)) cur = paramDefault(opId, other);
      const list = Array.isArray(want) ? want : [want];
      if (!list.some((w) => String(w) === String(cur))) return false;
    }
  }
  return true;
}

// ---- secrets -----------------------------------------------------------------

/** Whether the parameter can hold a secret at all (for audits / tests). */
export function secretMode(opId, name) {
  const def = paramDef(opId, name);
  return def && def.secret ? def.secret : false;
}

/** Whether this value is a secret (masked, never printed, asked before saving). */
// step.secretParams: names the user marked "treat as secret" on that step
// (any field; masked, stripped and tainted exactly like schema secrets).
export function isUserSecret(step, name) {
  return !!(step && Array.isArray(step.secretParams) && step.secretParams.includes(name));
}
const hasValue = (v) => v !== undefined && v !== null && typeof v !== 'boolean' && typeof v !== 'object' && String(v).trim() !== '';

export function isSecretParam(opId, name, value, step = null) {
  if (variableRef(value)) return false;
  if (step && isUserSecret(step, name) && hasValue(value)) return true;
  const mode = secretMode(opId, name);
  if (!mode) return false;
  if (value === undefined || value === null || String(value).trim() === '') return mode === true;
  if (mode === true) return true;
  if (mode === 'unlessPublic') return !keyIsPublicOnly(value);
  if (mode === 'ifPrivate') return keyHasPrivate(value);
  return false;
}

/**
 * Text that may be printed for a secret value: "not set" / "set" / for keys
 * "private key, SHA-256 1a2b3c4d" (fingerprint of the public half).
 */
export function secretSummary(opId, name, value) {
  const s = value === undefined || value === null ? '' : String(value);
  if (!s.trim()) return 'not set';
  const def = paramDef(opId, name) || {};
  if (def.type === 'key' || /key/i.test(name)) {
    try {
      const sum = summarizeKeyField(s, 'any');
      if (sum && sum.keys && sum.fingerprint) return `private key, SHA-256 ${sum.fingerprint.slice(0, 8)}`;
      if (sum && sum.keys) return 'private key set';
    } catch { /* fall through */ }
  }
  return 'set';
}

export const SECRET_MASK = '<secret hidden>';

/** Copy of a steps tree with every secret value replaced by SECRET_MASK (or by `with`). */
export function maskSecretsInSteps(steps, replacement = SECRET_MASK) {
  return (steps || []).map((st) => {
    if (!st || typeof st !== 'object') return st;
    if (st.kind === 'loop') {
      const out = { ...st, steps: maskSecretsInSteps(st.steps, replacement) };
      if (Array.isArray(st.iterationParams)) {
        const kids = st.steps || [];
        out.iterationParams = st.iterationParams.map((it) => {
          if (!it || typeof it !== 'object') return it;
          const o = {};
          for (const [idx, patch] of Object.entries(it)) {
            const kid = kids[Number(idx)];
            o[idx] = patch && typeof patch === 'object' ? maskParams(kid && kid.id, patch, replacement, kid) : patch;
          }
          return o;
        });
      }
      return out;
    }
    if (!st.params) return st;
    return { ...st, params: maskParams(st.id, st.params, replacement, st) };
  });
}
function maskParams(opId, params, replacement, step = null) {
  const out = {};
  for (const [k, v] of Object.entries(params)) {
    out[k] = (hasValue(v) && isSecretParam(opId, k, v, step)) ? replacement : v;
  }
  return out;
}

/** Every secret value in a steps tree: [{ path, opId, name, label }]. */
export function findSecrets(steps, prefix = '') {
  const out = [];
  (steps || []).forEach((st, i) => {
    const path = `${prefix}${i + 1}`;
    if (!st || typeof st !== 'object') return;
    if (st.kind === 'loop') {
      out.push(...findSecrets(st.steps, `${path}.`));
      (st.iterationParams || []).forEach((it) => {
        for (const [idx, patch] of Object.entries(it || {})) {
          for (const [k, v] of Object.entries(patch || {})) {
            const kid = (st.steps || [])[Number(idx)];
            const id = kid && kid.id;
            if (hasValue(v) && isSecretParam(id, k, v, kid)) out.push({ path: `${path}.${Number(idx) + 1}`, opId: id, name: k, label: (paramDef(id, k) || {}).label || k, user: isUserSecret(kid, k) });
          }
        }
      });
      return;
    }
    for (const [k, v] of Object.entries(st.params || {})) {
      if (hasValue(v) && isSecretParam(st.id, k, v, st)) out.push({ path, opId: st.id, name: k, label: (paramDef(st.id, k) || {}).label || k, user: isUserSecret(st, k) });
    }
  });
  return out;
}

/** Steps with every secret field left empty (explicit ''). */
export function stripSecretsFromSteps(steps) { return maskSecretsInSteps(steps, ''); }

// ---- step warnings -------------------------------------------------------------

/**
 * Warnings for one recipe step: unknown operation id, parameter names the
 * operation does not take (typos), empty required fields, wrong types,
 * select values outside their options. Values are never echoed for secrets.
 */
export function stepWarnings(step, op) {
  const out = [];
  if (!step || typeof step !== 'object' || step.kind === 'loop') return out;
  if (!op) { out.push(`unknown operation "${step.id}" - the recipe cannot run until this step is removed or fixed`); return out; }
  const declared = new Set(op.params || []);
  const legacy = op.legacyParams || {};
  const params = step.params || {};
  for (const [k, v] of Object.entries(params)) {
    if (!declared.has(k) && !Object.prototype.hasOwnProperty.call(legacy, k)) {
      const near = [...declared].find((d) => d.toLowerCase() === k.toLowerCase() || editDistance(d, k) <= 2);
      out.push(`unknown parameter "${k}"${near ? ` (did you mean "${near}"?)` : ''} - ignored`);
    }
  }
  for (const k of declared) {
    if (k === 'variableManager') continue;
    const def = paramDef(op.id, k);
    if (!def) continue;
    const v = params[k];
    // a legacy name may carry the value of an empty new one
    if (isEmpty(v) && Object.entries(legacy).some(([oldName, newName]) => newName === k && !isEmpty(params[oldName]))) continue;
    if (!isParamVisible(op.id, k, params)) {
      // hidden by showIf / visibleIf: not sent to the operation
      if (!isEmpty(v) && String(v) !== String(paramDefault(op.id, k))) out.push(`${fieldName(def, k)} is ignored (hidden by the current settings)`);
      continue;
    }
    const p = paramProblem(op.id, k, v);
    if (p) { out.push(isSecretParam(op.id, k, v) ? p.replace(/ \(got [^)]*\)$/, '') : p); continue; }
    if (v === undefined || v === null || isEmpty(v)) continue;
    if (def.type === 'select' && Array.isArray(def.options) && !def.freeOptions && !variableRef(v)) {
      const ok = def.options.some((o) => String(typeof o === 'object' ? o.value : o) === String(v));
      if (!ok) out.push(`${fieldName(def, k)} has value "${String(v).slice(0, 30)}", which is not one of its options`);
    }
  }
  return out;
}

function editDistance(a, b) {
  a = a.toLowerCase(); b = b.toLowerCase();
  if (Math.abs(a.length - b.length) > 2) return 99;
  const d = Array.from({ length: a.length + 1 }, (_, i) => [i, ...new Array(b.length).fill(0)]);
  for (let j = 1; j <= b.length; j++) d[0][j] = j;
  for (let i = 1; i <= a.length; i++) {
    for (let j = 1; j <= b.length; j++) {
      d[i][j] = Math.min(d[i - 1][j] + 1, d[i][j - 1] + 1, d[i - 1][j - 1] + (a[i - 1] === b[j - 1] ? 0 : 1));
    }
  }
  return d[a.length][b.length];
}


// ---- byte summary at a field ---------------------------------------------------
// For key / IV / nonce / salt / tag fields (a format control or `expectBytes`)
// and for secrets: what the value is as bytes, without showing it.
//   { text: '32 bytes (hex) - sha256 1a2b3c4d', warn: 'AES needs 16, 24 or 32 bytes; this is 23' }
// expectBytes: [lengths] | { min, max } | { param, values: { v: lengths }, default }
export function expectedBytes(opId, name, params = {}) {
  const def = paramDef(opId, name);
  const e = def && def.expectBytes;
  if (!e) return null;
  if (Array.isArray(e) || (typeof e === 'object' && ('min' in e || 'max' in e) && !('param' in e))) return e;
  if (typeof e === 'object' && e.param) {
    let cur = params ? params[e.param] : undefined;
    if (cur === undefined || cur === null || cur === '') cur = paramDefault(opId, e.param);
    const v = e.values && Object.prototype.hasOwnProperty.call(e.values, String(cur)) ? e.values[String(cur)] : e.default;
    return v === undefined ? null : v;
  }
  return null;
}

export function fieldByteSummary(opId, name, value, params = {}) {
  const def = paramDef(opId, name);
  if (!def || def.type === 'key' || def.type === 'select' || def.type === 'number' || def.type === 'boolean') return null;
  const s = value === undefined || value === null ? '' : String(value);
  if (!s.trim()) return null;
  // a "$name" (or a partly typed "$na") reference is not the value: the field
  // shows the variable's own summary instead, never a length warning on the text
  if (/^\s*\$[A-Za-z0-9_]*\s*$/.test(s)) return null;
  const fp = def.fileFormatParam;
  const sizes = expectedBytes(opId, name, params);
  if (!fp && !sizes && !def.secret) return null;
  let fmt = fp ? (params && params[fp] !== undefined && params[fp] !== null && params[fp] !== '' ? params[fp] : paramDefault(opId, fp)) : (def.secret ? 'text' : 'hex');
  fmt = String(fmt || 'text').toLowerCase();
  if (s.startsWith('data:')) fmt = 'file';
  const what = def.expectLabel || (def.label || name);
  const okLen = (n) => !sizes || (Array.isArray(sizes) ? (!sizes.length || sizes.includes(n)) : (n >= (sizes.min ?? 0) && n <= (sizes.max ?? Infinity)));
  let bytes = null, read = fmt, warn = '';
  let alternatives = [];
  if (['text', 'hex', 'base64', 'file'].includes(fmt)) {
    try { bytes = toBytes(s, fmt, def.label || name); } catch (e) { return { text: `not readable as ${fmt}`, warn: String(e.message || e).slice(0, 160) }; }
  } else {
    // Auto: the same plausible reading the op uses (a fitting length wins,
    // then hex, Base64, text) - shown, with the other readings as one-click
    // alternatives; never a stop
    const c = autoChoice(s, sizes);
    const pick = c.chosen || (c.alternatives && c.alternatives[0]) || autoReadings(s)[0];
    bytes = pick.bytes; read = `auto: ${pick.format}`;
    alternatives = (c.chosen ? c.alternatives : (c.alternatives || []).slice(1)).filter((r) => r.format !== pick.format).map((r) => ({ format: r.format, bytes: r.bytes.length }));
  }
  const n = bytes.length;
  const hex = Array.from(sha256(bytes).slice(0, 4), (b) => b.toString(16).padStart(2, '0')).join('');
  if (!warn && sizes && !okLen(n)) warn = `${what} needs ${sizesText(sizes)} bytes; this is ${n}`;
  return { text: `${n} byte${n === 1 ? '' : 's'} (${read}) - sha256 ${hex}`, warn, read: bytes ? read.replace(/^auto: /, '') : '', bytes: n, alternatives };
}

/** Secret-flagged fields of a recipe that are empty (e.g. after a share link). */
export function emptySecretFields(steps, prefix = '') {
  const out = [];
  (steps || []).forEach((st, i) => {
    const path = `${prefix}${i + 1}`;
    if (!st || typeof st !== 'object') return;
    if (st.kind === 'loop') { out.push(...emptySecretFields(st.steps, `${path}.`)); return; }
    for (const [k, v] of Object.entries(st.params || {})) {
      if (v !== '') continue;
      if (secretMode(st.id, k) === true || isUserSecret(st, k)) out.push({ path, name: k, label: (paramDef(st.id, k) || {}).label || k });
    }
  });
  return out;
}
