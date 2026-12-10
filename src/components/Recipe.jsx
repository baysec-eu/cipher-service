import React, { useState, useRef, useMemo, useContext, createContext } from 'react';
import { X, GripVertical, Settings, ChevronDown, ChevronUp, ChevronRight, Download, Upload, Repeat, Rows } from 'lucide-react';
import { operations } from '../lib/opCatalog.js';
import { isLoopStep, loopLabel, makeLoopStep, parseRecipeDocument, recipeToCode, recipeExportFilename } from '../lib/recipes.js';
import { Undo2, Redo2 } from 'lucide-react';
import './notifications.css';
import { StoreAsControl, InputFromControl, VariablesContext } from './VariablesPanel.jsx';
import ParamField, { isParamVisible, paramLabel, describeValue, formatSize } from './ParamField.jsx';
import { parameterDefinitions } from '../lib/parameterDefinitions.js';
import { variableRef, defaultParamsFor, paramDef, paramDefault, stepWarnings, isSecretParam, isUserSecret, secretSummary, normalizeParamValue } from '../lib/paramSchema.js';
import { prepareStepsWithSecrets } from './SecretsDialog.jsx';
// "Store output as $name": key derivation, key generation and hashes usually
// feed a later step's key, so "continue with the input" starts ON for them.
const PASS_ON_DEFAULT = /hkdf|pbkdf|kdf|scrypt|argon|bcrypt|derive|keygen|generate_key|_generate$|random_bytes|sha|md5|md4|blake|keccak|ripemd|sm3|whirlpool|hmac|hash|crc/;

// Key values present anywhere in the recipe, so a key field can copy the key
// of another step ("Copy key from step...") instead of copy-paste.
const RecipeKeysContext = createContext([]);
function collectKeys(steps, prefix = '') {
  const out = [];
  (steps || []).forEach((st, i) => {
    const label = `${prefix}${i + 1}`;
    if (isLoopStep(st)) { out.push(...collectKeys(st.steps, `${label}.`)); return; }
    Object.entries(st.params || {}).forEach(([k, v]) => {
      const def = parameterDefinitions[k];
      if (def && def.type === 'key' && typeof v === 'string' && v.trim()) {
        out.push({ label: `${label}. ${st.name || st.id} - ${def.label || k}`, value: v, path: label, param: k });
      }
    });
  });
  return out;
}
// Step header badge: definition label + a short value. Secret values are
// never printed ("set" / "not set" / key fingerprint).
const badgeLabel = (opId, key) => {
  const def = paramDef(opId, key);
  const l = (def && def.label) || key;
  return l.replace(/\s*\([^)]*\)\s*$/, '') || l;
};
const badgeValue = (opId, key, value, step = null) => {
  // values are shown (nothing is hidden on screen); long ones keep both ends
  const s = String(value);
  const def = paramDef(opId, key) || {};
  if (def.type === 'boolean') return value === true || s === 'true' ? 'on' : 'off';
  if (def.type === 'select' && Array.isArray(def.options)) {
    const o = def.options.find((x) => String(typeof x === 'object' ? x.value : x) === s);
    const l = o && typeof o === 'object' ? String(o.label).replace(/\s*\([^)]*\)\s*$/, '') : '';
    if (l && l.length <= 18) return l;
  }
  if (s.length > 4096 || s.startsWith('data:')) { const d = describeValue(s); return `${d.name} (${formatSize(d.size)})`; }
  const flat = s.replace(/\s+/g, ' ').trim();
  if (flat.length > 28) return `${flat.slice(0, 13)}...${flat.slice(-12)}`;
  return flat;
};
const badgeTitle = (key, value) => {
  const s = String(value);
  return `${key}: ${s.length > 2000 ? `${s.slice(0, 2000)}... (${s.length} chars)` : s}`;
};

// ---------------------------------------------------------------------------
// Immutable tree mutators. A "path" is an array of indices into nested .steps.
// An empty path refers to the top-level recipe array (the loop container root).
// ---------------------------------------------------------------------------
function cloneInsert(tree, containerPath, step) {
  if (containerPath.length === 0) return [...tree, step];
  const [i, ...rest] = containerPath;
  const copy = tree.slice();
  copy[i] = { ...copy[i], steps: cloneInsert(copy[i].steps || [], rest, step) };
  return copy;
}
function cloneRemove(tree, path) {
  const [i, ...rest] = path;
  const copy = tree.slice();
  if (rest.length === 0) { copy.splice(i, 1); return copy; }
  copy[i] = { ...copy[i], steps: cloneRemove(copy[i].steps || [], rest) };
  return copy;
}
function cloneUpdate(tree, path, updater) {
  const [i, ...rest] = path;
  const copy = tree.slice();
  if (rest.length === 0) { copy[i] = updater(copy[i]); return copy; }
  copy[i] = { ...copy[i], steps: cloneUpdate(copy[i].steps || [], rest, updater) };
  return copy;
}
function cloneMove(tree, path, dir) {
  const [i, ...rest] = path;
  if (rest.length === 0) {
    const j = i + dir;
    if (j < 0 || j >= tree.length) return tree;
    const copy = tree.slice();
    [copy[i], copy[j]] = [copy[j], copy[i]];
    return copy;
  }
  const copy = tree.slice();
  copy[i] = { ...copy[i], steps: cloneMove(copy[i].steps || [], rest, dir) };
  return copy;
}

// --- Drag & drop helpers (mutable deep clone, reference-stable targeting) ----
const deepClone = (v) => (typeof structuredClone === 'function' ? structuredClone(v) : JSON.parse(JSON.stringify(v)));
const parsePath = (attr) => (attr ? attr.split('-').map(Number) : []);

function getContainerArray(root, containerPath) {
  let arr = root;
  for (const i of containerPath) arr = arr[i].steps;
  return arr;
}
function getParentArrayAndStep(root, path) {
  let arr = root;
  for (let k = 0; k < path.length - 1; k++) arr = arr[path[k]].steps;
  const index = path[path.length - 1];
  return { parentArr: arr, index, step: arr[index] };
}
// containerPath is inside (or equal to) the source subtree -> illegal move.
function isInsideSource(sourcePath, containerPath) {
  if (containerPath.length < sourcePath.length) return false;
  for (let k = 0; k < sourcePath.length; k++) if (containerPath[k] !== sourcePath[k]) return false;
  return true;
}

// --- Parameter editor ------------------------------------------------------
// Display order: a format selector (fileFormatParam of a value field) is
// shown right after its value field, wherever it sits in the op's list.
function displayOrder(opId, params) {
  const fmtOf = new Map();
  for (const p of params) { const d = paramDef(opId, p); if (d && d.fileFormatParam && params.includes(d.fileFormatParam)) fmtOf.set(p, d.fileFormatParam); }
  const owned = new Set(fmtOf.values());
  // the key passphrase sits directly under the key field it unlocks
  const keyField = params.find((p) => { const d = paramDef(opId, p); return d && d.type === 'key'; });
  const pass = keyField && params.includes('keyPassphrase') ? 'keyPassphrase' : null;
  const out = [];
  for (const p of params) {
    if (owned.has(p) || p === pass) continue;
    out.push(p);
    if (fmtOf.has(p)) out.push(fmtOf.get(p));
    if (p === keyField && pass) out.push(pass);
  }
  return out;
}

// a format selector belongs to the group of its value field
function isAdvanced(opId, name, params) {
  const d = paramDef(opId, name);
  if (d && d.advanced) return true;
  const owner = params.find((p) => { const od = paramDef(opId, p); return od && od.fileFormatParam === name; });
  return !!(owner && (paramDef(opId, owner) || {}).advanced);
}
const isDefaultValue = (opId, name, v) => v === undefined || v === null || String(v) === String(paramDefault(opId, name) ?? '');

const ParamEditor = ({ step, params, onChange, onChangeMany, onToggleSecret, operation, pathLabel }) => {
  const allKeys = useContext(RecipeKeysContext);
  const [more, setMore] = useState(false);
  const opId = operation?.id;
  // a value taken from a variable ("$name") brings its own form: its format selector is not shown
  const fromVar = new Set(params.filter((p) => variableRef(step.params ? step.params[p] : undefined)).map((p) => (paramDef(opId, p) || {}).fileFormatParam).filter(Boolean));
  const order = displayOrder(opId, params).filter((p) => p !== 'variableManager' && isParamVisible(opId, p, step.params) && !fromVar.has(p));
  const basic = order.filter((p) => !isAdvanced(opId, p, params));
  const advanced = order.filter((p) => isAdvanced(opId, p, params));
  const changed = advanced.filter((p) => !isDefaultValue(opId, p, step.params ? step.params[p] : undefined)).length;
  const field = (paramName) => {
    const def = paramDef(opId, paramName);
    const fieldId = `pf-${pathLabel}-${paramName}`;
    const siblings = def && def.type === 'key' ? allKeys.filter((k) => !(k.path === pathLabel && k.param === paramName)) : [];
    return (
      <div key={paramName} className="param-input-group pf-group">
        <label className="param-label" htmlFor={fieldId} title={def?.description}>{def ? paramLabel(opId, paramName) : paramName}</label>
        <ParamField id={fieldId} name={paramName} value={step.params ? step.params[paramName] : undefined} operation={operation} params={step.params || {}}
          onChange={(v) => onChange(paramName, v)} onSetParams={onChangeMany} siblingKeys={siblings}
          userSecret={isUserSecret(step, paramName)} onToggleSecret={onToggleSecret ? (on) => onToggleSecret(paramName, on) : null} />
      </div>
    );
  };
  return (
    <div className="recipe-step-params-panel">
      {basic.map(field)}
      {advanced.length > 0 && (
        <div className="pf-more">
          <button type="button" className="pf-more-toggle" aria-expanded={more} onClick={() => setMore(!more)}>
            {more ? <ChevronDown size={13} /> : <ChevronRight size={13} />} More options ({advanced.length}{changed ? `, ${changed} changed` : ''})
          </button>
          {more && advanced.map(field)}
        </div>
      )}
    </div>
  );
};

// --- Operation step view ---------------------------------------------------
const OpStepView = ({ step, path, operation, actions, onStepDragStart, isFirst, isLast }) => {
  const [showParams, setShowParams] = useState(false);
  const allParams = operation?.params || [];
  const hasParams = allParams.length > 0;

  const warnings = useMemo(() => stepWarnings(step, operation), [step, operation]);
  const onParamChange = (paramName, value) => {
    const def = paramDef(operation?.id, paramName);
    // number fields keep a number in the recipe (same rule as the graph); anything else is stored as typed
    const coerced = def ? normalizeParamValue(operation?.id, paramName, value) : value;
    actions.update(path, (s) => ({ ...s, params: { ...(s.params || {}), [paramName]: coerced } }));
  };
  const onParamsChange = (patch) => {
    actions.update(path, (s) => ({ ...s, params: { ...(s.params || {}), ...patch } }));
  };
  // per-step "treat as secret" flags (step.secretParams)
  const onToggleSecret = (paramName, on) => {
    actions.update(path, (s) => {
      const cur = new Set(Array.isArray(s.secretParams) ? s.secretParams : []);
      if (on) cur.add(paramName); else cur.delete(paramName);
      const next = { ...s };
      if (cur.size) next.secretParams = [...cur]; else delete next.secretParams;
      return next;
    });
  };

  return (
    <div className="recipe-item" data-steppath={path.join('-')}>
      <div className={`recipe-step ${step.type || 'operation'}`} draggable onDragStart={(e) => onStepDragStart(e, path)}>
        <div className="recipe-step-header">
          <div className="recipe-step-drag" title="Drag to move / nest"><GripVertical size={14} /></div>
          <div className="recipe-step-content">
            <span className="recipe-step-name">{step.name || step.id}</span>
            {hasParams && step.params && (
              <div className="recipe-step-params-inline">
                {(() => {
                  // hidden (showIf) parameters are not sent to the op, so no badge either
                  const shown = Object.entries(step.params).filter(([key, value]) => !(value === '' || value === undefined || key === 'variableManager') && isParamVisible(operation?.id, key, step.params));
                  return [
                    ...shown.slice(0, 6).map(([key, value]) => <span key={key} className={`param-badge${isSecretParam(operation?.id, key, value, step) ? ' secret' : ''}`} title={badgeTitle(key, value)}>{badgeLabel(operation?.id, key)}: {badgeValue(operation?.id, key, value, step)}</span>),
                    shown.length > 6 ? <span key="__more" className="param-badge">+{shown.length - 6}</span> : null
                  ];
                })()}
              </div>
            )}
          </div>
          <div className="recipe-step-controls">
            <InputFromControl value={step.inputFrom || ''} onChange={(name) => actions.update(path, (s0) => { const { inputFrom, ...rest } = s0; return name ? { ...rest, inputFrom: name } : rest; })} />
            <StoreAsControl value={step.storeAs || ''}
              passThrough={!!step.passThrough}
              defaultPassThrough={PASS_ON_DEFAULT.test(step.id || '')}
              onPassThrough
              onChange={(name, pass) => actions.update(path, (s0) => { const { storeAs, passThrough, ...rest } = s0; return name ? { ...rest, storeAs: name, ...(pass ? { passThrough: true } : {}) } : rest; })} />
            {hasParams && (
              <button className="recipe-step-control" onClick={() => setShowParams(!showParams)} title="Edit parameters"><Settings size={12} /></button>
            )}
            {showParams && hasParams && <button type="button" className="recipe-button pio-phone-only step-done" onClick={() => setShowParams(false)}>Done</button>}
            <div className="recipe-step-move-controls">
              <button className="recipe-step-control" onClick={() => actions.move(path, -1)} disabled={isFirst} title="Move up"><ChevronUp size={12} /></button>
              <button className="recipe-step-control" onClick={() => actions.move(path, 1)} disabled={isLast} title="Move down"><ChevronDown size={12} /></button>
            </div>
            <button className="recipe-step-remove" onClick={() => actions.remove(path)} title="Remove"><X size={12} /></button>
          </div>
        </div>
        {warnings.length > 0 && (
          <div className="pf-warn" role="alert">{warnings.map((w, i) => <div key={i}>{w}</div>)}</div>
        )}
        {showParams && hasParams && <ParamEditor step={step} params={allParams} onChange={onParamChange} onChangeMany={onParamsChange} onToggleSecret={onToggleSecret} operation={operation} pathLabel={path.map((i) => i + 1).join('.')} />}
      </div>
    </div>
  );
};

// --- Loop step view --------------------------------------------------------
const LoopStepView = ({ step, path, actions, onStepDragStart, isFirst, isLast, depth }) => {
  const [collapsed, setCollapsed] = useState(false);
  const [addId, setAddId] = useState('');
  const mode = step.mode || 'repeat';

  const setField = (field, value) => actions.update(path, (s) => {
    const next = { ...s, [field]: value };
    next.name = loopLabel(next);
    return next;
  });

  const addChildOp = (opId) => {
    if (!opId) return;
    const op = operations.find(o => o.id === opId);
    if (!op) return;
    actions.insert(path, { id: op.id, name: op.name, type: op.type, params: defaultParamsFor(op) });
    setAddId('');
  };

  return (
    <div className="recipe-item" data-steppath={path.join('-')}>
      <div className={`recipe-loop depth-${depth}`} draggable onDragStart={(e) => onStepDragStart(e, path)}>
        <div className="recipe-loop-header">
          <div className="recipe-step-drag" title="Drag loop to move / nest"><GripVertical size={14} /></div>
          <button className="recipe-step-control" onClick={() => setCollapsed(!collapsed)} title={collapsed ? 'Expand' : 'Collapse'}>
            {collapsed ? <ChevronRight size={14} /> : <ChevronDown size={14} />}
          </button>
          {mode === 'forEach' ? <Rows size={14} /> : <Repeat size={14} />}

          {mode === 'repeat' ? (
            <span className="recipe-loop-field">
              <span className="recipe-loop-title">Repeat</span>
              <input type="number" min="0" className="param-input" value={step.times ?? 1}
                onChange={(e) => setField('times', parseInt(e.target.value, 10) || 0)} />
              <span>times</span>
            </span>
          ) : (
            <>
              <span className="recipe-loop-title">For each item</span>
              <span className="recipe-loop-field">
                <span>split by</span>
                <select className="param-input" value={step.delimiter === '' ? 'char' : (step.delimiter === '\n' ? 'line' : 'custom')}
                  onChange={(e) => {
                    const v = e.target.value;
                    setField('delimiter', v === 'char' ? '' : v === 'line' ? '\n' : (step.delimiter && step.delimiter !== '\n' ? step.delimiter : ','));
                  }}>
                  <option value="line">line</option>
                  <option value="char">char</option>
                  <option value="custom">custom</option>
                </select>
              </span>
              {step.delimiter !== '' && step.delimiter !== '\n' && (
                <span className="recipe-loop-field">
                  <span>delimiter</span>
                  <input type="text" className="param-input" value={step.delimiter ?? ''} onChange={(e) => setField('delimiter', e.target.value)} />
                </span>
              )}
              <span className="recipe-loop-field">
                <span>join with</span>
                <select className="param-input" aria-label="Join results with"
                  value={joinChoice(step)}
                  onChange={(e) => {
                    const v = e.target.value;
                    setField('join', v === 'same' ? (step.delimiter ?? '\n') : v === 'line' ? '\n' : v === 'none' ? '' : v === 'space' ? ' ' : (step.join && !['\n', '', ' '].includes(step.join) ? step.join : ','));
                  }}>
                  <option value="line">line</option>
                  <option value="none">nothing</option>
                  <option value="space">space</option>
                  <option value="custom">custom</option>
                </select>
              </span>
              {joinChoice(step) === 'custom' && (
                <span className="recipe-loop-field">
                  <span>join</span>
                  <input type="text" className="param-input" aria-label="Join string" value={step.join ?? ''} onChange={(e) => setField('join', e.target.value)} />
                </span>
              )}
            </>
          )}

          <span className="recipe-loop-sep">-</span>
          <span className="recipe-loop-count">{(step.steps || []).length} step(s)</span>
          <div className="recipe-step-controls" style={{ marginLeft: 'auto' }}>
            <div className="recipe-step-move-controls">
              <button className="recipe-step-control" onClick={() => actions.move(path, -1)} disabled={isFirst} title="Move up"><ChevronUp size={12} /></button>
              <button className="recipe-step-control" onClick={() => actions.move(path, 1)} disabled={isLast} title="Move down"><ChevronDown size={12} /></button>
            </div>
            <button className="recipe-step-remove" onClick={() => actions.remove(path)} title="Remove loop"><X size={12} /></button>
          </div>
        </div>

        {!collapsed && (
          <div className="recipe-loop-body" data-looppath={path.join('-')}>
            <StepList steps={step.steps || []} basePath={path} actions={actions} onStepDragStart={onStepDragStart} depth={depth + 1} />
            {isLast && (
              <div className="recipe-loop-target" role="status">
                {step.addAfter ? (
                  <>
                    <span>New steps from the list go after this loop</span>
                    <button className="recipe-button" onClick={() => actions.update(path, (s0) => { const { addAfter, ...rest } = s0; return rest; })}>Add inside instead</button>
                  </>
                ) : (
                  <>
                    <span>New steps from the list go inside this loop</span>
                    <button className="recipe-button" onClick={() => actions.update(path, (s0) => ({ ...s0, addAfter: true }))}>Add next steps after it</button>
                  </>
                )}
              </div>
            )}
            <div className="recipe-loop-add">
              <select value={addId} onChange={(e) => addChildOp(e.target.value)} className="param-input-full">
                <option value="">+ add operation...</option>
                {operations.map(op => <option key={op.id} value={op.id}>{op.name}</option>)}
              </select>
              <button className="recipe-button" onClick={() => actions.insert(path, makeLoopStep('repeat'))} title="Add nested repeat loop"><Repeat size={12} /> loop</button>
              <button className="recipe-button" onClick={() => actions.insert(path, makeLoopStep('forEach'))} title="Add nested forEach loop"><Rows size={12} /> forEach</button>
            </div>
          </div>
        )}
      </div>
    </div>
  );
};

// forEach join string -> select value. `join` defaults to the delimiter.
function joinChoice(step) {
  const j = step.join !== undefined ? step.join : (step.delimiter !== undefined ? step.delimiter : '\n');
  if (j === '\n') return 'line';
  if (j === '') return 'none';
  if (j === ' ') return 'space';
  return 'custom';
}

// --- Recursive list --------------------------------------------------------
const StepList = ({ steps, basePath, actions, onStepDragStart, depth }) => (
  <>
    {steps.map((step, i) => {
      const path = [...basePath, i];
      const common = { path, actions, onStepDragStart, isFirst: i === 0, isLast: i === steps.length - 1, depth };
      if (isLoopStep(step)) return <LoopStepView key={`loop-${path.join('-')}`} step={step} {...common} />;
      return <OpStepView key={`${step.id}-${path.join('-')}`} step={step} operation={operations.find(op => op.id === step.id)} {...common} />;
    })}
  </>
);

// --- Top-level Recipe panel ------------------------------------------------
const Recipe = ({ recipe, onUpdateRecipe, history }) => {
  const fileInputRef = useRef(null);
  const [ioNotice, setIoNotice] = useState(null); // { kind: 'error'|'warn'|'ok', text }
  const listRef = useRef(null);
  const dropTargetRef = useRef(null);       // { containerPath, index } computed from pointer
  const [indicator, setIndicator] = useState(null); // { top, left, width } px in list coords
  const recipeKeys = useMemo(() => collectKeys(recipe), [recipe]);

  // Reference-stable move: deep-clone, splice source out of its parent array,
  // then splice it into the target array (located by reference so shared-
  // container index shifts and self-drops are handled correctly).
  const performMove = (fromPath, containerPath, insertIndex) => {
    if (isInsideSource(fromPath, containerPath)) return; // cannot drop into itself
    const root = deepClone(recipe);
    const containerArr = getContainerArray(root, containerPath);
    const beforeObj = (insertIndex == null || insertIndex < 0 || insertIndex >= containerArr.length) ? null : containerArr[insertIndex];
    const { parentArr, index, step } = getParentArrayAndStep(root, fromPath);
    if (!step) return;
    if (beforeObj === step) return; // dropped onto its own position: no-op
    parentArr.splice(index, 1);
    let at = beforeObj ? containerArr.indexOf(beforeObj) : containerArr.length;
    if (at < 0) at = containerArr.length;
    containerArr.splice(at, 0, step);
    onUpdateRecipe(root);
  };

  const performInsertOp = (op, containerPath, insertIndex) => {
    const root = deepClone(recipe);
    const containerArr = getContainerArray(root, containerPath);
    const step = { id: op.id, name: op.name, type: op.type, params: defaultParamsFor(op) };
    const at = insertIndex == null ? containerArr.length : Math.max(0, Math.min(insertIndex, containerArr.length));
    containerArr.splice(at, 0, step);
    onUpdateRecipe(root);
  };

  const onStepDragStart = (e, path) => {
    e.stopPropagation();
    e.dataTransfer.setData('application/x-recipe-move', JSON.stringify(path));
    e.dataTransfer.effectAllowed = 'move';
  };

  // DROP ANYWHERE: the whole list (and every loop body) is one drop surface.
  // The pointer position decides placement:
  //  - the deepest loop body under the pointer is the target container (else
  //    top level);
  //  - within that container, the insertion index is the first direct child
  //    whose vertical midpoint is below the pointer (top half = before, bottom
  //    half = after), else append.
  // A single accent insertion line is drawn at the computed position.
  const computeTarget = (e) => {
    const scroller = listRef.current;
    if (!scroller) return null;
    let container = e.target.closest ? e.target.closest('[data-looppath]') : null;
    if (!container || !scroller.contains(container)) container = scroller;
    const containerPath = parsePath(container === scroller ? '' : container.getAttribute('data-looppath'));
    const childEls = Array.from(container.querySelectorAll(':scope > [data-steppath]'));

    let index = childEls.length;
    for (let k = 0; k < childEls.length; k++) {
      const r = childEls[k].getBoundingClientRect();
      if (e.clientY < r.top + r.height / 2) { index = k; break; }
    }

    const sRect = scroller.getBoundingClientRect();
    let top; let left; let width;
    if (childEls.length === 0) {
      const cRect = container.getBoundingClientRect();
      top = cRect.top - sRect.top + scroller.scrollTop + 8;
      left = cRect.left - sRect.left + scroller.scrollLeft + 8;
      width = cRect.width - 16;
    } else {
      const ref = index < childEls.length ? childEls[index] : childEls[childEls.length - 1];
      const r = ref.getBoundingClientRect();
      top = (index < childEls.length ? r.top : r.bottom) - sRect.top + scroller.scrollTop;
      left = r.left - sRect.left + scroller.scrollLeft;
      width = r.width;
    }
    return { containerPath, index, top, left, width };
  };

  const onSurfaceDragOver = (e) => {
    e.preventDefault();
    try { e.dataTransfer.dropEffect = 'move'; } catch (_) { /* noop */ }
    const t = computeTarget(e);
    if (!t) return;
    dropTargetRef.current = { containerPath: t.containerPath, index: t.index };
    setIndicator({ top: t.top, left: t.left, width: t.width });
  };

  const onSurfaceDrop = (e) => {
    e.preventDefault();
    const t = dropTargetRef.current;
    setIndicator(null);
    dropTargetRef.current = null;
    if (!t) return;
    const moveJson = e.dataTransfer.getData('application/x-recipe-move');
    const opJson = e.dataTransfer.getData('application/json');
    if (moveJson) { try { performMove(JSON.parse(moveJson), t.containerPath, t.index); } catch (_) { /* ignore */ } }
    else if (opJson) { try { performInsertOp(JSON.parse(opJson), t.containerPath, t.index); } catch (_) { /* ignore */ } }
  };

  const onSurfaceDragLeave = (e) => {
    if (!listRef.current || !listRef.current.contains(e.relatedTarget)) {
      setIndicator(null);
      dropTargetRef.current = null;
    }
  };

  const actions = {
    insert: (containerPath, step) => onUpdateRecipe(cloneInsert(recipe, containerPath, step)),
    remove: (path) => onUpdateRecipe(cloneRemove(recipe, path)),
    update: (path, updater) => onUpdateRecipe(cloneUpdate(recipe, path, updater)),
    move: (path, dir) => onUpdateRecipe(cloneMove(recipe, path, dir))
  };

  const clearRecipe = () => onUpdateRecipe([]);
  const varsCtx = useContext(VariablesContext);

  // Export in the same "cipher-recipe" format the Recipe code panel shows.
  const exportRecipe = async () => {
    // Export writes everything as it is (no secrets prompt)
    const prep = await prepareStepsWithSecrets(recipe, 'export', varsCtx.panel || []);
    if (!prep) { setIoNotice({ kind: 'warn', text: 'Save canceled' }); return; }
    const text = recipeToCode(prep.steps, { created: new Date().toISOString(), ...(prep.secrets ? { containsSecrets: prep.secrets } : {}) }, prep.variables);
    const blob = new Blob([text], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = recipeExportFilename(recipe);
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
  };

  // Import goes through the same parser as the code panel, so every format it
  // accepts imports too; unknown formats and newer versions are reported.
  const loadRecipe = async (event) => {
    const file = event.target.files[0];
    if (!file) return;
    try {
      const text = await file.text();
      const { steps, warnings, variables } = parseRecipeDocument(text, new Map(operations.map(o => [o.id, o])));
      onUpdateRecipe(steps);
      const toFill = variables.length && varsCtx.mergeVars ? varsCtx.mergeVars(variables) : [];
      if (toFill.length) warnings.push(`fill in ${toFill.map((n) => `$${n}`).join(', ')} (left out of the file)`);
      setIoNotice(warnings.length
        ? { kind: 'warn', text: `Imported ${file.name} - ${warnings.join('; ')}` }
        : { kind: 'ok', text: `Imported ${file.name} (${steps.length} step${steps.length === 1 ? '' : 's'})` });
    } catch (error) {
      setIoNotice({ kind: 'error', text: `Could not import ${file.name}: ${error.message}` });
    }
    if (fileInputRef.current) fileInputRef.current.value = '';
  };

  return (
    <div className="recipe-panel">
      <div className="recipe-header">
        <h3>Recipe ({recipe.length} step{recipe.length === 1 ? '' : 's'})</h3>
        <div className="recipe-controls">
          <button className="recipe-button" onClick={() => actions.insert([], makeLoopStep('repeat'))} title="Add a repeat loop"><Repeat size={14} /> Loop</button>
          <button className="recipe-button" onClick={() => actions.insert([], makeLoopStep('forEach'))} title="Add a forEach loop"><Rows size={14} /> ForEach</button>
          {recipe.length > 0 && (
            <button className="recipe-button export-button" onClick={exportRecipe} title="Save the recipe as a JSON file"><Download size={14} /> Save</button>
          )}
          <input type="file" ref={fileInputRef} accept=".recipe.json,.json" onChange={loadRecipe} style={{ display: 'none' }} />
          <button className="recipe-button load-button" onClick={() => fileInputRef.current?.click()} title="Import recipe from JSON"><Upload size={14} /> Import</button>
          {history && (
            <>
              <button className="recipe-button" onClick={history.undo} disabled={!history.canUndo} title="Undo (Ctrl+Z)" aria-label="Undo"><Undo2 size={14} /></button>
              <button className="recipe-button" onClick={history.redo} disabled={!history.canRedo} title="Redo (Ctrl+Shift+Z)" aria-label="Redo"><Redo2 size={14} /></button>
            </>
          )}
          <button className="clear-button" onClick={clearRecipe}>Clear all</button>
        </div>
      </div>
      {ioNotice && (
        <div className={`recipe-io-notice ${ioNotice.kind}`} role="status">
          <span>{ioNotice.text}</span>
          <button className="recipe-step-control" onClick={() => setIoNotice(null)} title="Dismiss" aria-label="Dismiss"><X size={12} /></button>
        </div>
      )}

      <div
        className="recipe-steps-container"
        ref={listRef}
        onDragOver={onSurfaceDragOver}
        onDrop={onSurfaceDrop}
        onDragLeave={onSurfaceDragLeave}
      >
        {recipe.length === 0 ? (
          <div className="recipe-empty-state">
            <p>Add operations from the list</p>
          </div>
        ) : (
          <RecipeKeysContext.Provider value={recipeKeys}>
            <StepList steps={recipe} basePath={[]} actions={actions} onStepDragStart={onStepDragStart} depth={0} />
          </RecipeKeysContext.Provider>
        )}
        {indicator && (
          <div className="recipe-insertion-line" style={{ top: `${indicator.top}px`, left: `${indicator.left}px`, width: `${indicator.width}px` }} />
        )}
      </div>
    </div>
  );
};

export default Recipe;
