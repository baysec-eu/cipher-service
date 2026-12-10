import React, { useState, useEffect, useRef } from 'react';
import { Code, ChevronDown, ChevronRight, Copy, Check, Play } from 'lucide-react';
import { operations } from '../lib/opCatalog.js';
import { bytesSignatureReplacer, isBytesParam } from '../lib/paramBytes.js';
import { recipeToCode, parseRecipeDocument } from '../lib/recipes.js';
import './RecipeLibrary.css';

const opsIndex = new Map(operations.map(o => [o.id, o]));

// A live, two-way code view of the recipe. It always PREVIEWS the current
// recipe serialized as JSON (updates whenever the visual recipe / graph
// changes), and it is EDITABLE: valid edits/pastes rebuild the recipe
// (debounced, and on blur / Apply). Malformed input shows an inline error and
// never wipes the current recipe. Mono, dark, square.
// Real values are shown, keys included (nothing is hidden on screen); the
// with / without secrets choice applies only to Export, library Save and Share.
const RecipeCodePanel = ({ recipe, onApply, readOnly: readOnlyProp = false }) => {
  const [collapsed, setCollapsed] = useState(true); // header row only until opened
  const readOnly = readOnlyProp;
  // Attached files kept as bytes show as a short placeholder (a 50 MB file is
  // never turned into text here); Apply puts the bytes back.
  const filesRef = useRef(new Map()); // id -> bytes value
  const fileIds = useRef(new WeakMap());
  const mapSteps = (list, fn) => (list || []).map((st) => {
    if (!st || typeof st !== 'object') return st;
    const out = { ...st };
    if (Array.isArray(st.steps)) out.steps = mapSteps(st.steps, fn);
    if (st.params && typeof st.params === 'object') out.params = Object.fromEntries(Object.entries(st.params).map(([k, v]) => [k, fn(v)]));
    return out;
  });
  const hideFiles = (list) => mapSteps(list, (v) => {
    if (!isBytesParam(v)) return v;
    let id = fileIds.current.get(v);
    if (!id) { id = Math.random().toString(16).slice(2, 8); fileIds.current.set(v, id); filesRef.current.set(id, v); }
    return `<attached file ${v.name || 'bytes'}, ${v.bytes.length} bytes #f${id}>`;
  });
  const restoreFiles = (list) => mapSteps(list, (v) => {
    const m = typeof v === 'string' ? /^<attached file .*, \d+ bytes #f([0-9a-f]+)>$/.exec(v) : null;
    return m && filesRef.current.has(m[1]) ? filesRef.current.get(m[1]) : v;
  });
  const codeOf = (r0) => {
    const r = hideFiles(r0 || []);
    return recipeToCode(r || []);
  };
  const [text, setText] = useState(() => codeOf(recipe));
  const [error, setError] = useState('');
  const [warnings, setWarnings] = useState([]);
  const warnSigRef = useRef(null);
  const [copied, setCopied] = useState(false);
  const editingRef = useRef(false);
  const debounceRef = useRef(null);
  const lastSyncedRef = useRef(null); // text last produced from the recipe

  // Reflect external recipe changes into the code view while the user is not
  // actively editing the text (the live preview direction).
  useEffect(() => {
    if (editingRef.current) return;
    const t = codeOf(recipe);
    lastSyncedRef.current = t;
    setText(t);
    setError('');
    // Keep parse warnings while the recipe is the one they were raised for.
    if (JSON.stringify(recipe || [], bytesSignatureReplacer) !== warnSigRef.current) setWarnings([]);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [recipe]);

  const tryApply = (value) => {
    if (readOnly) return false;
    try {
      let { steps, warnings: w } = parseRecipeDocument(value, opsIndex);
      if (String(value).includes('<attached file ')) steps = restoreFiles(steps);
      setError('');
      setWarnings(w);
      warnSigRef.current = JSON.stringify(steps, bytesSignatureReplacer);
      onApply(steps);
      return true;
    } catch (e) {
      setError(e.message);
      setWarnings([]);
      return false;
    }
  };

  const onTextChange = (value) => {
    setText(value);
    editingRef.current = true;
    if (debounceRef.current) clearTimeout(debounceRef.current);
    debounceRef.current = setTimeout(() => tryApply(value), 400);
  };

  const onFocus = () => { editingRef.current = true; };

  const onBlur = () => {
    if (debounceRef.current) clearTimeout(debounceRef.current);
    if (readOnly) { editingRef.current = false; return; }
    // Unchanged text: nothing to apply (re-applying would drop editor-only
    // fields of the live recipe, e.g. a loop's "add after" choice).
    if (text === lastSyncedRef.current) { editingRef.current = false; return; }
    const ok = tryApply(text);
    // If valid, release editing so the live preview re-canonicalises from the
    // new recipe. If invalid (or there are warnings to read), keep the user's
    // text intact.
    editingRef.current = !ok;
  };

  const applyNow = () => {
    if (debounceRef.current) clearTimeout(debounceRef.current);
    if (readOnly) return;
    const ok = tryApply(text);
    editingRef.current = !ok;
  };

  const copy = async () => {
    try {
      await navigator.clipboard.writeText(text);
      setCopied(true);
      setTimeout(() => setCopied(false), 1500);
    } catch (e) { /* clipboard unavailable */ }
  };

  return (
    <div className={`recipe-code-panel ${collapsed ? 'collapsed' : ''}`}>
      <div className="recipe-code-header">
        <button className="recipe-step-control" onClick={() => setCollapsed(!collapsed)} title={collapsed ? 'Expand' : 'Collapse'}>
          {collapsed ? <ChevronRight size={14} /> : <ChevronDown size={14} />}
        </button>
        <Code size={14} />
        <span className="recipe-code-title" title="Live preview and editor of the recipe (JSON)">Recipe code</span>
        <div className="recipe-code-controls">
          <button className="recipe-button" onClick={applyNow} disabled={readOnly} title={readOnlyProp ? 'Read-only while the graph has branches - edit it in Graph' : 'Parse and apply the code to the recipe'}><Play size={12} /> Apply</button>
          <button className="recipe-button" onClick={copy} title="Copy recipe JSON">{copied ? <Check size={12} /> : <Copy size={12} />} {copied ? 'Copied' : 'Copy'}</button>
        </div>
      </div>
      {!collapsed && (
        <div className="recipe-code-body">
          <textarea
            className="recipe-code-textarea"
            value={text}
            onChange={(e) => onTextChange(e.target.value)}
            onFocus={onFocus}
            onBlur={onBlur}
            readOnly={readOnly}
            spellCheck={false}
            autoComplete="off"
            autoCorrect="off"
            wrap="off"
            placeholder='[{ "id": "base64_encode" }]'
          />
          {error && <div className="recipe-code-error" role="alert">{error}</div>}
          {!error && warnings.length > 0 && <div className="recipe-code-warning" role="status">{warnings.join('; ')}</div>}
        </div>
      )}
    </div>
  );
};

export default RecipeCodePanel;
