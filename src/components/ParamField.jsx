import React, { useRef, useState, useMemo, useContext } from 'react';
import { VariablesContext } from './VariablesPanel.jsx';
import { Paperclip, X, KeyRound, Pencil, AlertTriangle, Eye, EyeOff, Lock } from 'lucide-react';
import { paramDef, paramDefault, toBool, isParamVisible as schemaVisible, isRequiredParam, isSecretParam, secretMode, normalizeParamValue, fieldByteSummary, variableRef, variableProblem } from '../lib/paramSchema.js';
import { summarizeKeyField } from '../lib/crypto/keyLoader.js';
import { summarizeFamilyKey } from '../lib/crypto/keyFamilies.js';
import './ParamField.css';

// ---------------------------------------------------------------------------
// Shared parameter field used by the linear recipe and the graph nodes.
//
// Renders a parameter from its definition (select / number / textarea / key /
// text) and gives every text-like parameter file attachment: a paperclip
// button and drag-and-drop onto the field. How an attached file becomes the
// parameter value is declared per parameter with `file`:
//   'text'    text files only (a binary file is refused with a message)
//   'hex'     text files as text, binary files as hex
//   'base64'  text files as text, binary files as base64
//   'dataurl' text files as text, binary files as data:<mime>;name=..;base64,..
//   'auto'    (default) text files as text, binary files as base64
// `fileFormatParam` names a sibling select that is switched to the encoding
// used (e.g. keyFormat -> hex) when a binary file is attached.
//
// Large values are shown as a chip (name, size, type, remove) instead of being
// dumped into an input. The value itself always stays inline in the recipe.
// ---------------------------------------------------------------------------

const CHIP_THRESHOLD = 4096;          // chars: above this the value is shown as a chip
const EDIT_LIMIT = 256 * 1024;        // chars: above this the value is not editable inline
export const LARGE_WARN = 1024 * 1024; // chars: warn that the recipe JSON becomes large

// Session-only memory of attached file names (value -> name). Data URLs also
// carry the name inside the value (;name=...), so it survives reloads.
const fileNames = new Map();

const TEXT_TYPES = new Set(['string', 'text', 'textarea', 'key', undefined, '']);

export function formatSize(n) {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / 1024 / 1024).toFixed(1)} MB`;
}

function bytesToHex(b) {
  const parts = new Array(b.length);
  for (let i = 0; i < b.length; i++) parts[i] = (b[i] < 16 ? '0' : '') + b[i].toString(16);
  return parts.join('');
}
function bytesToBase64(b) {
  let s = '';
  for (let i = 0; i < b.length; i += 0x8000) s += String.fromCharCode.apply(null, b.subarray(i, i + 0x8000));
  return btoa(s);
}

/** Convert a File to a parameter value per the `file` mode. */
// Files above this size are attached as bytes even when they are text: no
// giant string in the page, no main-thread conversion.
const BYTES_ATTACH_TEXT_LIMIT = 1024 * 1024;

export async function fileToParamValue(file, mode = 'auto') {
  const bytes = new Uint8Array(await file.arrayBuffer());
  const mime = file.type || 'application/octet-stream';
  if (bytes.length > BYTES_ATTACH_TEXT_LIMIT && mode !== 'text') {
    return { value: { kind: 'bytes', bytes, name: file.name, mime }, binary: true, encoding: 'bytes' };
  }
  let text = null;
  if (!bytes.includes(0)) {
    try { text = new TextDecoder('utf-8', { fatal: true }).decode(bytes); } catch { text = null; }
  }
  if (text !== null) return { value: text, binary: false, encoding: 'text' };
  const m = mode || 'auto';
  if (m === 'text') throw new Error(`${file.name} is a binary file; this parameter expects a text file`);
  // Binary files travel as bytes (to the worker as structured data); the
  // pipeline hands them to the operation in the form its format control declares.
  return { value: { kind: 'bytes', bytes, name: file.name, mime }, binary: true, encoding: 'bytes' };
  if (m === 'hex') return { value: bytesToHex(bytes), binary: true, encoding: 'hex' };
  if (m === 'dataurl') {
    const mime = file.type || 'application/octet-stream';
    return { value: `data:${mime};name=${encodeURIComponent(file.name)};base64,${bytesToBase64(bytes)}`, binary: true, encoding: 'dataurl' };
  }
  return { value: bytesToBase64(bytes), binary: true, encoding: 'base64' };
}

// Describe a (possibly large) value for the chip.
export function describeValue(v) {
  const s = String(v == null ? '' : v);
  const du = /^data:([^,;]*)((?:;[^,;]*)*?),/.exec(s);
  if (du) {
    const nameM = /;name=([^;,]*)/.exec(du[2] || '');
    const b64 = /;base64/.test(du[2] || '');
    const payload = s.length - du[0].length;
    const bytes = b64 ? Math.floor(payload * 3 / 4) - (s.endsWith('==') ? 2 : s.endsWith('=') ? 1 : 0) : payload;
    return { name: nameM ? decodeURIComponent(nameM[1]) : (fileNames.get(s) || 'attached file'), size: bytes, type: `binary${du[1] ? ', ' + du[1] : ''}` };
  }
  const name = fileNames.get(s) || 'attached data';
  const compact = s.replace(/\s+/g, '');
  if (/-----BEGIN [A-Z ]+-----/.test(s)) return { name, size: s.length, type: 'PEM text' };
  if (compact.length > 64 && /^[0-9a-fA-F]+$/.test(compact) && compact.length % 2 === 0) return { name, size: compact.length / 2, type: 'binary as hex' };
  if (compact.length > 64 && /^[A-Za-z0-9+/]+={0,2}$/.test(compact) && compact.length % 4 === 0) return { name, size: Math.floor(compact.length * 3 / 4), type: 'binary as base64' };
  return { name, size: s.length, type: 'text' };
}

function stop(e) { e.stopPropagation(); }

// A select whose options are data formats renders as a segmented control.
const FORMAT_VALUES = new Set(['text', 'utf8', 'hex', 'base64', 'base64url', 'file', 'auto', 'raw', 'bytes', 'binary']);
function isFormatSelect(opts) {
  return opts.length >= 2 && opts.length <= 6 && opts.every((o) => FORMAT_VALUES.has(String(o.value).toLowerCase()))
    && opts.some((o) => String(o.value) === 'hex') && opts.some((o) => /^(text|base64)$/.test(String(o.value)));
}
function shortFormatLabel(l) {
  const s = String(l).replace(/\s*\([^)]*\)\s*$/, '');
  return /^auto/i.test(s) ? 'Auto' : /^hexa/i.test(s) ? 'Hex' : s;
}
// Suggest (never assume) that a value typed as text is hex or Base64.
function looksEncoded(v) {
  const t = String(v || '').trim();
  if (t.length < 8 || t.length > 1024 * 1024) return null;
  const c = t.replace(/[\s:]/g, '').replace(/^0x/i, '');
  if (/^[0-9a-f]+$/i.test(c) && c.length % 2 === 0) return 'hex';
  if (/^[A-Za-z0-9+/_-]+={0,2}$/.test(c) && c.length % 4 === 0 && /[g-zG-Z+/=_-]/.test(c) && /[0-9]/.test(c) && /[A-Z]/.test(c) && /[a-z]/.test(c)) return 'base64';
  return null;
}

// Key summary line under a key field.
// keyUse "<need>:<family>" -> non-RSA family key; plain need -> RSA
const LEVEL_PARAM = { mlkem: 'mlkemLevel', mldsa: 'mldsaLevel', slhdsa: 'slhVariant', falcon: 'falconVariant' };
const KEYGEN_OP = {
  ed25519: ['ed25519_keygen'], ed448: ['ed448_keygen'], x25519: ['x25519_keygen'], x448: ['x448_keygen'],
  ec: ['ec_keygen', 'curve'], mlkem: ['mlkem_keygen', 'mlkemLevel'], mldsa: ['mldsa_keygen', 'mldsaLevel'],
  slhdsa: ['slhdsa_keygen', 'slhVariant'], falcon: ['falcon_keygen', 'falconVariant'], hybrid: ['hybrid_kem_keygen', 'hybridSuite'], dh: ['dh_generate', 'dhGroup']
};
function KeySummary({ value, need, def, params }) {
  const [needPart, family] = String(need).split(':');
  const hintCurve = params && params.curve;
  const hintLevel = family && params ? params[LEVEL_PARAM[family]] : undefined;
  const sum = useMemo(() => (family
    ? summarizeFamilyKey(value, family, needPart, { curve: hintCurve, level: hintLevel })
    : summarizeKeyField(value, need)), [value, need, family, needPart, hintCurve, hintLevel]);
  if (!sum) return null;
  const keyKind = def.keyKind || 'any';
  if (!sum.keys && def.keySecretOk) {
    return <div className="pf-key-summary" title="Not a key: the value is used as an HMAC secret">HMAC secret, {String(value).length} chars</div>;
  }
  const warn = keyKind === 'rsa' || family || need !== 'any' ? sum.warn : '';
  const bad = !sum.keys;
  return (
    <div className={`pf-key-summary ${bad || warn ? 'pf-bad' : ''}`} title={sum.fingerprint ? `SHA-256 of SPKI DER: ${sum.fingerprint}` : undefined}>
      <span>{sum.text}</span>
      {sum.uses && <span> - {sum.uses}</span>}
      {warn && <span> - {warn}</span>}
      {sum.fingerprint && <span className="pf-fp"> - SHA-256 {sum.fingerprint.slice(0, 16)}...</span>}
      {sum.pkPrefix && <span className="pf-fp"> - public {sum.pkPrefix}...</span>}
    </div>
  );
}

/**
 * Props:
 *   name, value, onChange(value), operation (catalogue entry), params (all step params),
 *   onSetParams({ name: value, ... }) for a combined update, compact (graph node),
 *   siblingKeys: [{ label, value }] other steps' key values to copy from (linear only)
 */
// Nothing is hidden on screen (owner decision: a cryptanalysis tool shows its
// values). Secret fields are ordinary visible monospace fields with the live
// byte summary; `secret` only matters for what leaves the tool (export, library
// save, share link). `forceSecret` (Graph taint) is accepted and ignored for display.
// userSecret / onToggleSecret: the per-step "exclude from export and share"
// flag (step.secretParams), offered on fields the schema does not already flag.
// An attached file kept as bytes: name, size and a short SHA-256 fingerprint
// (computed asynchronously by WebCrypto, off the main thread's critical path).
function BytesAttachment({ value, label, compact, onRemove }) {
  const [fp, setFp] = useState('');
  React.useEffect(() => {
    let live = true;
    setFp('');
    const sub = globalThis.crypto && globalThis.crypto.subtle;
    if (sub) sub.digest('SHA-256', value.bytes).then((h) => { if (live) setFp(Array.from(new Uint8Array(h).slice(0, 6), (b) => b.toString(16).padStart(2, '0')).join('')); }).catch(() => {});
    return () => { live = false; };
  }, [value]);
  return (
    <div className={`pf-field ${compact ? 'pf-is-compact' : ''}`} onMouseDown={compact ? stop : undefined} onClick={compact ? stop : undefined}>
      <div className="pf-row">
        <div className="pf-chip" title={value.name || 'attached file'}>
          <Paperclip size={12} />
          <span className="pf-chip-name">{value.name || 'attached file'}</span>
          <span className="pf-chip-meta">{formatSize(value.bytes.length)} - bytes{fp ? ` - ${fp}` : ''}</span>
          <button type="button" className="pf-btn" title="Remove" aria-label={`Remove ${label}`} onClick={onRemove}><X size={12} /></button>
        </div>
      </div>
    </div>
  );
}

// "$" variables menu / autocomplete. items: [{ name, secret, computed, summary? }].
// Keyboard: arrows move, Enter picks, Esc closes.
const VarMenu = ({ items, query = '', onPick, onClose, labelledBy, focusFirst = false }) => {
  const list = items.filter((v) => !query || v.name.toLowerCase().startsWith(query.toLowerCase()));
  const [at, setAt] = useState(0);
  const ref = useRef(null);
  const onKey = (e) => {
    if (e.key === 'ArrowDown') { e.preventDefault(); setAt((i) => Math.min(list.length - 1, i + 1)); }
    else if (e.key === 'ArrowUp') { e.preventDefault(); setAt((i) => Math.max(0, i - 1)); }
    else if (e.key === 'Enter') { e.preventDefault(); if (list[at]) onPick(list[at].name); }
    else if (e.key === 'Escape') { e.preventDefault(); onClose(); }
  };
  VarMenu.lastKey = onKey;
  return (
    <div className="pf-varmenu" role="listbox" aria-labelledby={labelledBy} ref={ref} onMouseDown={stop}>
      {list.length === 0 && <div className="pf-varmenu-empty">{items.length ? 'no matching variable' : 'no variables - add one in Variables'}</div>}
      {list.map((v, i) => (
        <button key={v.name} type="button" role="option" aria-selected={i === at} className={`pf-varmenu-item ${i === at ? 'active' : ''}`}
          onMouseEnter={() => setAt(i)} onClick={(e) => { stop(e); onPick(v.name); }} onKeyDown={onKey} autoFocus={focusFirst && i === at}>
          <span className="pf-varmenu-name">${v.name}</span>
          {v.computed && <span className="pf-varmenu-tag">computed</span>}
          {v.secret && <span className="pf-varmenu-tag">secret</span>}
        </button>
      ))}
    </div>
  );
};

const ParamField = ({ name, value, onChange, operation, params = {}, onSetParams, compact = false, siblingKeys = [], id, forceSecret = false, userSecret = false, onToggleSecret = null }) => {
  const opId = operation ? operation.id : null;
  const def = paramDef(opId, name) || {};
  const type = def.type;
  // run variables ("$name" references)
  const varsCtx = useContext(VariablesContext) || { variables: [] };
  const variables = varsCtx.variables || [];
  const [varOpen, setVarOpen] = useState(false); // '$' button menu
  const [typing, setTyping] = useState(false); // typing a "$name" by hand
  const takesVar = type !== 'select' && type !== 'boolean';
  const dflt = paramDefault(opId, name);
  const dfltText = dflt === undefined || dflt === null || dflt === '' ? '' : String(dflt);
  // Absent (undefined) = the default runs, so the field shows the default as
  // its value. An explicit '' is shown empty with a placeholder that says what
  // happens: an error for a required field, otherwise the field is passed empty.
  const notSet = value === undefined || value === null;
  const required = isRequiredParam(opId, name);
  const ph = required ? 'required' : (def.placeholder || (dfltText ? `empty - default ${dfltText.length > 20 ? dfltText.slice(0, 20) + '...' : dfltText} not used` : 'empty'));
  const shownValue = notSet ? (dflt === undefined || dflt === null ? '' : dflt) : value;
  const hasVal = shownValue !== undefined && shownValue !== null && String(shownValue).trim() !== '';
  const secret = forceSecret || (userSecret && hasVal) || isSecretParam(opId, name, shownValue);
  const canMark = !!onToggleSecret && !secretMode(opId, name) && type !== 'select' && type !== 'boolean';
  const markBtn = canMark ? (
    <button type="button" className={`pf-btn pf-mark ${userSecret ? 'on' : ''}`} aria-pressed={userSecret}
      title={userSecret ? 'Left out of share links - click to include' : 'Leave out of share links'}
      aria-label={`${userSecret ? 'Include' : 'Leave'} ${def.label || name} ${userSecret ? 'in' : 'out of'} share links`}
      onClick={(e) => { stop(e); onToggleSecret(!userSecret); }} onMouseDown={stop}>
      <Lock size={13} />
    </button>
  ) : null;
  const reveal = true;
  const masked = false; // nothing is masked on screen
  const fileRef = useRef(null);
  const [dragOver, setDragOver] = useState(false);
  const [editing, setEditing] = useState(false);
  const [err, setErr] = useState('');
  const [genBits, setGenBits] = useState('2048');
  const [busy, setBusy] = useState(false);
  const textLike = TEXT_TYPES.has(type);
  if (value && typeof value === 'object' && value.kind === 'bytes' && value.bytes) {
    return <BytesAttachment value={value} label={def.label || name} compact={compact} onRemove={() => { onChange(''); setErr(''); }} />;
  }
  const str = shownValue === undefined || shownValue === null ? '' : String(shownValue);
  const need = (operation && operation.keyUse && operation.keyUse[name]) || 'any';
  const fieldId = id || `pf-${operation ? operation.id : 'op'}-${name}`;

  const attach = async (file) => {
    if (!file) return;
    setErr('');
    try {
      const res = await fileToParamValue(file, def.file || 'auto');
      if (res.encoding === 'bytes') { onChange(res.value); setEditing(false); return; }
      fileNames.set(res.value, file.name);
      if (res.binary && def.fileFormatParam && onSetParams && operation && (operation.params || []).includes(def.fileFormatParam)) {
        // one update for both, so the sibling change cannot overwrite the value
        const sib = paramDef(opId, def.fileFormatParam);
        const hasFile = sib && Array.isArray(sib.options) && sib.options.some((o) => (typeof o === 'object' ? o.value : o) === 'file');
        onSetParams({ [name]: res.value, [def.fileFormatParam]: res.encoding === 'dataurl' ? (hasFile ? 'file' : 'base64') : res.encoding });
      } else {
        onChange(res.value);
      }
      setEditing(false);
    } catch (e) {
      setErr(e.message);
    }
  };

  const onDrop = (e) => {
    if (!textLike) return;
    e.preventDefault(); e.stopPropagation(); setDragOver(false);
    const f = e.dataTransfer.files && e.dataTransfer.files[0];
    if (f) attach(f);
  };
  const onDragOver = (e) => {
    if (!textLike) return;
    if (Array.from(e.dataTransfer.types || []).includes('Files')) { e.preventDefault(); e.stopPropagation(); setDragOver(true); }
  };

  const generate = async () => {
    setBusy(true); setErr('');
    try {
      const fam = String(need).split(':')[1];
      if (fam && KEYGEN_OP[fam]) {
        const [opId, lvlParam] = KEYGEN_OP[fam];
        const { applyOperation } = await import('../lib/index.js');
        const p = lvlParam && params && params[lvlParam] !== undefined && params[lvlParam] !== '' ? { [lvlParam]: params[lvlParam] } : {};
        onChange(String(await applyOperation(opId, '', p)));
      } else {
        const { generateRSAKeyPair } = await import('../lib/crypto.js'); // loaded on first use
        const kp = await generateRSAKeyPair(parseInt(genBits, 10));
        onChange(`Algorithm: RSA-${genBits}\n\nPublicKey:\n${kp.publicKeyPem}\n\nPrivateKey:\n${kp.privateKeyPem}`);
      }
    } catch (e) { setErr(e.message); }
    setBusy(false);
  };

  // ---- non text-like: select / number / boolean -------------------------
  const refName = takesVar ? variableRef(value) : null;
  // typing "$" (and a name prefix) opens the variables list as autocomplete
  const typedQuery = takesVar && typeof value === 'string' && /^\$[A-Za-z0-9_]*$/.test(value) ? value.slice(1) : null;
  const onTyped = (v) => { onChange(v); setVarOpen(false); setTyping(/^\$[A-Za-z0-9_]*$/.test(v)); };
  const onTypedKey = (e) => {
    if (typedQuery !== null && ['ArrowDown', 'ArrowUp', 'Enter', 'Escape'].includes(e.key) && VarMenu.lastKey) VarMenu.lastKey(e);
  };
  const pickVar = (n) => { setVarOpen(false); setTyping(false); onChange(`$${n}`); };
  const varBtn = takesVar ? (
    <span className="pf-var-wrap">
      <button type="button" className={`pf-btn pf-var ${varOpen ? 'on' : ''}`} title="Use a variable" aria-label={`Use a variable for ${def.label || name}`}
        aria-haspopup="listbox" aria-expanded={varOpen} onMouseDown={stop} onClick={(e) => { stop(e); setVarOpen(!varOpen); }}>$</button>
      {varOpen && <VarMenu items={variables} onPick={pickVar} onClose={() => setVarOpen(false)} focusFirst />}
    </span>
  ) : null;
  if (refName && !(typing && typedQuery !== null)) {
    const v = variables.find((x) => x.name === refName);
    const problem = variableProblem(value, variables);
    return (
      <div className={`pf-field ${compact ? 'pf-is-compact' : ''}`} onMouseDown={compact ? stop : undefined} onClick={compact ? stop : undefined}>
        <div className="pf-row">
          <div id={fieldId} className={`pf-chip pf-varchip ${problem ? 'pf-bad' : ''}`} title={`Takes the value of $${refName}`} tabIndex={0}>
            <span className="pf-chip-name">from ${refName}</span>
            {v && v.computed && <span className="pf-varmenu-tag">computed</span>}
            {v && v.secret && <span className="pf-varmenu-tag">secret</span>}
            <button type="button" className="pf-btn" title="Clear" aria-label={`Clear variable from ${def.label || name}`} onClick={(e) => { stop(e); onChange(''); }}><X size={12} /></button>
          </div>
          {varBtn}
        </div>
        {problem ? <div className="pf-error" role="alert">{problem}</div>
          : v && v.summary ? <div className="pf-bytes">{v.summary}</div> : null}
      </div>
    );
  }
  if (type === 'select' && Array.isArray(def.options)) {
    const opts = def.options.map((o) => (typeof o === 'object' ? o : { value: o, label: String(o) }));
    const known = opts.some((o) => String(o.value) === str);
    // the actual default is marked here, never baked into option labels
    const isDflt = (o) => dflt !== undefined && dflt !== null && dflt !== '' && String(o.value) === String(dflt);
    const pick = (raw) => { const o = opts.find((x) => String(x.value) === raw); onChange(o && typeof o.value === 'number' ? o.value : raw); };
    // Data-format choices (Text / Hex / Base64 / File ...) use the same
    // segmented control as the Input panel.
    if (isFormatSelect(opts) && (known || str === '')) {
      return (
        <div id={fieldId} className={`pf-toggle ${compact ? 'pf-toggle-compact' : ''}`} role="radiogroup" aria-label={def.label || name} title={def.description}
          onMouseDown={compact ? stop : undefined} onClick={compact ? stop : undefined}>
          {opts.map((o) => (
            <button key={String(o.value)} type="button" role="radio" aria-checked={String(o.value) === str} className={`${String(o.value) === str ? 'active' : ''} ${isDflt(o) ? 'is-default' : ''}`}
              title={`${o.label}${isDflt(o) ? ' (default)' : ''}`} onClick={() => pick(String(o.value))}>
              {shortFormatLabel(o.label)}
            </button>
          ))}
        </div>
      );
    }
    return (
      <select id={fieldId} className={compact ? 'pf-select pf-compact' : 'param-input-full pf-select'} value={str}
        onChange={(e) => pick(e.target.value)} onMouseDown={compact ? stop : undefined} title={def.description}>
        {str === '' && <option value="">{dfltText ? '(empty)' : '(none)'}</option>}
        {!known && str !== '' && <option value={str}>{str}</option>}
        {opts.map((o) => <option key={String(o.value)} value={String(o.value)}>{o.label}{isDflt(o) ? ' (default)' : ''}</option>)}
      </select>
    );
  }
  if (type === 'boolean') {
    const checked = notSet ? toBool(dflt === undefined ? false : dflt) : (str === '' ? false : toBool(value));
    return (
      <label className={`pf-check ${compact ? 'pf-compact-check' : ''}`} title={def.description} onMouseDown={compact ? stop : undefined} onClick={compact ? stop : undefined}>
        <input id={fieldId} type="checkbox" checked={checked} onChange={(e) => onChange(e.target.checked)} />
        <span>{checked ? 'on' : 'off'}</span>
      </label>
    );
  }
  if (type === 'number') {
    const numInput = (
      <input id={fieldId} type="number" className={compact ? 'pf-compact' : 'param-input-full'} value={str} title={def.description}
        min={def.min} max={def.max} step={def.step || 'any'}
        placeholder={ph} autoComplete={secret ? 'off' : undefined}
        onChange={(e) => onChange(normalizeParamValue(opId, name, e.target.value))} onMouseDown={compact ? stop : undefined} onClick={compact ? stop : undefined} />
    );
    if (!markBtn && !varBtn) return numInput;
    return (
      <div className="pf-row pf-num-row">
        {numInput}
        {varBtn}
        {markBtn}
      </div>
    );
  }
  if (!textLike) {
    return (
      <input id={fieldId} type="text" className={compact ? 'pf-compact' : 'param-input-full'} value={str} title={def.description}
        placeholder={ph} onChange={(e) => onChange(e.target.value)}
        onMouseDown={compact ? stop : undefined} onClick={compact ? stop : undefined} />
    );
  }

  // ---- text-like: chip for large / binary values ---------------------------
  const isChip = !editing && (str.length > CHIP_THRESHOLD || str.startsWith('data:'));
  const isKey = type === 'key';
  const multi = isKey || type === 'textarea' || type === 'text' || str.includes('\n');
  // a multi-line secret is replaced by a masked line (textareas cannot mask)
  const maskBlock = masked && multi && !isChip && str.includes('\n');
  // live byte summary (length, format read, short fingerprint, length warnings)
  const bytesSum = (() => { try { return fieldByteSummary(opId, name, str, params); } catch { return null; } })();
  const revealBtn = null;
  const info = isChip ? describeValue(str) : null;

  const attachBtn = (
    <button type="button" className="pf-btn" title={`Attach file${def.file && def.file !== 'auto' ? ` (binary as ${def.file})` : ''}`}
      aria-label={`Attach file to ${def.label || name}`} onClick={(e) => { stop(e); fileRef.current?.click(); }} onMouseDown={stop}>
      <Paperclip size={13} />
    </button>
  );

  return (
    <div className={`pf-field ${compact ? 'pf-is-compact' : ''} ${dragOver ? 'pf-drag' : ''}`}
      onDragOver={onDragOver} onDragLeave={() => setDragOver(false)} onDrop={onDrop}
      onMouseDown={compact ? stop : undefined} onClick={compact ? stop : undefined}>
      <div className="pf-row">
        {isChip ? (
          <div className="pf-chip" title={info.name}>
            <Paperclip size={12} />
            <span className="pf-chip-name">{info.name}</span>
            <span className="pf-chip-meta">{formatSize(info.size)} - {info.type}</span>
            {str.length > LARGE_WARN && (
              <span className="pf-chip-warn" title={`The recipe JSON will be about ${formatSize(str.length)} with this value inline`}>
                <AlertTriangle size={12} /> large
              </span>
            )}
            {str.length <= EDIT_LIMIT && (
              <button type="button" className="pf-btn" title="Edit as text" aria-label="Edit value as text" onClick={() => setEditing(true)}><Pencil size={12} /></button>
            )}
            <button type="button" className="pf-btn" title="Remove" aria-label={`Remove ${def.label || name}`} onClick={() => { onChange(''); setErr(''); }}><X size={12} /></button>
          </div>
        ) : maskBlock ? (
          <div id={fieldId} className={`pf-secret ${compact ? 'pf-compact' : ''}`} title="Secret value hidden" tabIndex={0}>
            hidden - {str.split('\n').length} lines, {str.length} chars
          </div>
        ) : masked ? (
          <input id={fieldId} type="password" className={`${compact ? 'pf-compact' : 'param-input-full'} pf-mono-input`} value={str}
            placeholder={ph} title={def.description} onChange={(e) => onChange(e.target.value)} autoComplete="off" spellCheck={false} />
        ) : (multi || secret) ? (
          <textarea id={fieldId} className={`pf-textarea ${isKey || secret ? 'pf-mono' : ''} ${compact ? 'pf-compact' : ''}`} rows={compact ? 2 : (isKey ? 4 : (secret && !multi ? (str.length > 64 ? 2 : 1) : 3))}
            value={str} spellCheck={false} placeholder={ph} title={def.description}
            onChange={(e) => onTyped(e.target.value)} onKeyDown={onTypedKey} onBlur={() => setTimeout(() => setTyping(false), 150)} />
        ) : (
          <input id={fieldId} type={masked ? 'password' : 'text'} className={compact ? 'pf-compact' : 'param-input-full'} value={str}
            placeholder={ph} title={def.description} onChange={(e) => onTyped(e.target.value)} onKeyDown={onTypedKey} onBlur={() => setTimeout(() => setTyping(false), 150)}
            autoComplete={secret ? 'off' : undefined} spellCheck={secret ? false : undefined} />
        )}
        {revealBtn}
        {markBtn}
        {varBtn}
        {!isChip && attachBtn}
      </div>
      {typing && typedQuery !== null && !varOpen && (
        <VarMenu items={variables} query={typedQuery} onPick={(n) => { setTyping(false); onChange(`$${n}`); }} onClose={() => setTyping(false)} />
      )}
      {isKey && !compact && (
        <div className="pf-key-tools">
          {isChip && attachBtn}
          {def.keyKind !== 'rsa' && KEYGEN_OP[String(need).split(':')[1]] && (
            <button type="button" className="pf-tool" onClick={generate} disabled={busy} title="Generate a new key pair of this family into this field">
              <KeyRound size={13} /> {busy ? 'Generating...' : 'Generate'}
            </button>
          )}
          {def.keyKind === 'rsa' && (
            <>
              <select className="pf-select pf-small" value={genBits} onChange={(e) => setGenBits(e.target.value)} aria-label="Key size for Generate" title="Key size">
                <option value="2048">2048</option><option value="3072">3072</option><option value="4096">4096</option>
              </select>
              <button type="button" className="pf-tool" onClick={generate} disabled={busy} title="Generate a new RSA key pair into this field">
                <KeyRound size={13} /> {busy ? 'Generating...' : 'Generate'}
              </button>
            </>
          )}
          {siblingKeys.length > 0 && (
            <select className="pf-select pf-small" value="" aria-label="Copy key from another step" title="Copy the key from another step"
              onChange={(e) => { const k = siblingKeys[parseInt(e.target.value, 10)]; if (k) onChange(k.value); }}>
              <option value="">Copy key from step...</option>
              {siblingKeys.map((k, i) => <option key={i} value={i}>{k.label}</option>)}
            </select>
          )}
        </div>
      )}
      {(() => {
        // "looks like hex - treat as hex?" (same chip as the Input panel)
        const fp = def.fileFormatParam;
        if (!fp || !onSetParams || isChip || masked || !(operation && (operation.params || []).includes(fp))) return null;
        const sib = paramDef(opId, fp);
        const cur = params[fp] === undefined || params[fp] === null || params[fp] === '' ? paramDefault(opId, fp) : params[fp];
        if (String(cur) !== 'text') return null;
        const enc = looksEncoded(str);
        const has = enc && sib && Array.isArray(sib.options) && sib.options.some((o) => String(typeof o === 'object' ? o.value : o) === enc);
        if (!has) return null;
        return (
          <div className="pf-chip-row">
            <button type="button" className="pf-suggest" onMouseDown={stop} onClick={(e) => { stop(e); onSetParams({ [fp]: enc }); }}>
              Looks like {enc === 'hex' ? 'hex' : 'Base64'} - treat as {enc === 'hex' ? 'hex' : 'Base64'}?
            </button>
          </div>
        );
      })()}
      {bytesSum && !isKey && (
        <div className={`pf-bytes ${bytesSum.warn ? 'pf-bad' : ''}`} role={bytesSum.warn ? 'alert' : undefined}>
          {bytesSum.text}{bytesSum.warn ? ` - ${bytesSum.warn}` : ''}
        </div>
      )}
      {(() => {
        // Auto read the value one way: say so, offer the other readings
        // ("read as 16 bytes of hex - use as 32 bytes of text?") - one click
        // makes the format explicit in the recipe
        const fp = def.fileFormatParam;
        if (!bytesSum || isKey || !bytesSum.alternatives || !bytesSum.alternatives.length || !fp || !onSetParams || !(operation && (operation.params || []).includes(fp))) return null;
        const sib = paramDef(opId, fp);
        const has = (f) => sib && Array.isArray(sib.options) && sib.options.some((o) => String(typeof o === 'object' ? o.value : o) === f);
        const alts = bytesSum.alternatives.filter((x) => has(x.format));
        if (!alts.length) return null;
        const nm = (f) => (f === 'base64' ? 'Base64' : f);
        return (
          <div className="pf-chip-row pf-alt-row">
            <span className="pf-bytes">read as {bytesSum.bytes} bytes of {nm(bytesSum.read)} -</span>
            {alts.map((x) => (
              <button key={x.format} type="button" className="pf-suggest" onMouseDown={stop} onClick={(e) => { stop(e); onSetParams({ [fp]: x.format }); }}>
                use as {x.bytes} bytes of {nm(x.format)}?
              </button>
            ))}
            {has(bytesSum.read) && (
              <button type="button" className="pf-suggest" onMouseDown={stop} onClick={(e) => { stop(e); onSetParams({ [fp]: bytesSum.read }); }}>
                keep {nm(bytesSum.read)}
              </button>
            )}
          </div>
        );
      })()}
      {isKey && <KeySummary value={str} need={need} def={def} params={params} />}
      {err && <div className="pf-error" role="alert">{err}</div>}
      <input ref={fileRef} type="file" style={{ display: 'none' }} tabIndex={-1}
        onChange={(e) => { attach(e.target.files && e.target.files[0]); e.target.value = ''; }} />
    </div>
  );
};

/** Whether a parameter should be shown (showIf / visibleIf of its definition). */
export function isParamVisible(opId, name, params) { return schemaVisible(opId, name, params); }

export function paramLabel(opId, name) {
  const def = paramDef(opId, name);
  return (def && def.label) || name;
}

export default ParamField;
